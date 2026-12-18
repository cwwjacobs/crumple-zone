import json
import os
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from crumple_zone.model_proxy import (
    CapabilityManager,
    HostModelProxy,
    LiveResponsesProvider,
    MockResponsesProvider,
    ProxyLimits,
    ProxyRejection,
)
from crumple_zone.model_proxy_http import running_proxy
from crumple_zone.trusted_events import TrustedTimeline
from crumple_zone.vsock_services import ModelVsockService, _read_http_request


class Clock:
    now = 1000

    def __call__(self):
        return self.now


class ModelProxyTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.limits = ProxyLimits(max_requests=2, max_request_bytes=128, max_response_bytes=4096, ttl_seconds=10)
        self.capabilities = CapabilityManager(self.limits, self.clock)
        self.provider = MockResponsesProvider()
        self.proxy = HostModelProxy(self.provider, self.limits, self.capabilities)
        self.token, self.record = self.capabilities.issue("run_0123456789abcdef")

    def body(self, model="gpt-5.4"):
        return json.dumps({"model": model, "input": "bounded"}, separators=(",", ":")).encode()

    def test_guest_receives_run_capability_not_provider_auth(self):
        self.proxy.handle("/v1/responses", self.token, self.body())
        self.assertNotIn(self.token, repr(self.provider.calls))
        self.assertEqual(self.provider.calls[0].provider_auth_owner, "HOST_PROXY")
        self.assertFalse(self.provider.calls[0].guest_authorization_forwarded)
        self.assertEqual(self.record.requests_used, 1)

    def test_endpoint_and_model_are_fixed(self):
        with self.assertRaisesRegex(ProxyRejection, "ENDPOINT_NOT_ALLOWED"):
            self.proxy.handle("/v1/chat/completions", self.token, self.body())
        with self.assertRaisesRegex(ProxyRejection, "MODEL_NOT_ALLOWED"):
            self.proxy.handle("/v1/responses", self.token, self.body("arbitrary-model"))
        self.assertEqual(self.record.requests_used, 0)

    def test_request_size_budget_and_expiry_fail_closed(self):
        with self.assertRaisesRegex(ProxyRejection, "REQUEST_TOO_LARGE"):
            self.proxy.handle("/v1/responses", self.token, b"x" * 129)
        self.proxy.handle("/v1/responses", self.token, self.body())
        self.proxy.handle("/v1/responses", self.token, self.body())
        with self.assertRaisesRegex(ProxyRejection, "REQUEST_BUDGET_EXHAUSTED"):
            self.proxy.handle("/v1/responses", self.token, self.body())
        other, _ = self.capabilities.issue("run_fedcba9876543210")
        self.clock.now += 10
        with self.assertRaisesRegex(ProxyRejection, "CAPABILITY_EXPIRED"):
            self.proxy.handle("/v1/responses", other, self.body())

    def test_response_size_is_enforced(self):
        provider = MockResponsesProvider(response_bytes=4097)
        proxy = HostModelProxy(provider, self.limits, self.capabilities)
        with self.assertRaisesRegex(ProxyRejection, "RESPONSE_TOO_LARGE"):
            proxy.handle("/v1/responses", self.token, self.body())

    def test_live_provider_absence_is_explicit_and_no_call_occurs(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ProxyRejection, "OPERATOR_CREDENTIAL_UNAVAILABLE"):
                LiveResponsesProvider().send(self.provider_request())

    def test_vsock_read_http_request_rejects_premature_eof_without_hanging(self):
        server_sock, client_sock = socket.socketpair()
        server_sock.settimeout(2)
        with server_sock, client_sock:
            client_sock.sendall(
                b"POST /v1/responses HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: 100\r\n\r\n"
                b"partial-body"
            )
            client_sock.shutdown(socket.SHUT_WR)
            started = time.monotonic()
            with self.assertRaisesRegex(ProxyRejection, "REQUEST_HTTP_INVALID"):
                _read_http_request(server_sock, 4096)
            self.assertLess(time.monotonic() - started, 1.0)

    def test_vsock_service_handles_premature_eof_and_malformed_content_length(self):
        with tempfile.TemporaryDirectory(prefix="crumple-vsock-eof-") as directory:
            sock_path = Path(directory) / "model.sock"
            timeline = TrustedTimeline("run_0123456789abcdef", "capability-bound-v1")
            service = ModelVsockService(sock_path, self.proxy, timeline, "a" * 32)
            service.start()
            try:
                # Case 1: truncated body EOF (client closes write side early).
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(2)
                    client.connect(str(sock_path))
                    client.sendall(
                        f"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer {self.token}\r\n"
                        "Content-Length: 64\r\n\r\nshort".encode()
                    )
                    client.shutdown(socket.SHUT_WR)
                    response = client.recv(4096)
                self.assertIn(b"403 Forbidden", response)
                self.assertIn(b"REQUEST_HTTP_INVALID", response)

                # Case 2: non-integer Content-Length.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(2)
                    client.connect(str(sock_path))
                    client.sendall(
                        f"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer {self.token}\r\n"
                        "Content-Length: nope\r\n\r\n".encode()
                    )
                    response = client.recv(4096)
                self.assertIn(b"403 Forbidden", response)
                self.assertIn(b"REQUEST_HTTP_INVALID", response)

                # Case 3: negative Content-Length.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(2)
                    client.connect(str(sock_path))
                    client.sendall(
                        f"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer {self.token}\r\n"
                        "Content-Length: -5\r\n\r\n".encode()
                    )
                    response = client.recv(4096)
                self.assertIn(b"403 Forbidden", response)
                self.assertIn(b"REQUEST_HTTP_INVALID", response)
            finally:
                service.stop()

            self.assertEqual(service.requests_observed, 0)
            rejected = [event for event in timeline.snapshot() if event["code"] == "MODEL_PROXY_REQUEST_REJECTED"]
            self.assertEqual(len(rejected), 3)

    def test_http_proxy_rejects_malformed_negative_and_truncated_content_length(self):
        with running_proxy(self.proxy) as server:
            host, port = server.server_address
            raw_cases = [
                (
                    f"POST /v1/responses HTTP/1.1\r\nHost: {host}\r\n"
                    f"Authorization: Bearer {self.token}\r\nContent-Length: notanint\r\n\r\n"
                ).encode(),
                (
                    f"POST /v1/responses HTTP/1.1\r\nHost: {host}\r\n"
                    f"Authorization: Bearer {self.token}\r\nContent-Length: -10\r\n\r\n"
                ).encode(),
                (
                    f"POST /v1/responses HTTP/1.1\r\nHost: {host}\r\n"
                    f"Authorization: Bearer {self.token}\r\n\r\n"
                ).encode(),
                (
                    f"POST /v1/responses HTTP/1.1\r\nHost: {host}\r\n"
                    f"Authorization: Bearer {self.token}\r\nContent-Length: 50\r\n\r\ntrunc"
                ).encode(),
            ]
            for raw_request in raw_cases:
                with socket.create_connection((host, port), timeout=2) as client:
                    client.settimeout(2)
                    client.sendall(raw_request)
                    client.shutdown(socket.SHUT_WR)
                    response = b""
                    while True:
                        chunk = client.recv(4096)
                        if not chunk:
                            break
                        response += chunk
                self.assertIn(b" 403 ", response)
                self.assertIn(b"REQUEST_HTTP_INVALID", response)

    def provider_request(self):
        self.proxy.handle("/v1/responses", self.token, self.body())
        return self.provider.calls[-1]


if __name__ == "__main__":
    unittest.main()
