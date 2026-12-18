# Crumple Zone Agent Notes

Crumple Zone (Build Target 1) is a stdlib-only Python 3.14 + Firecracker host-enforced evidence chamber for the locked synthetic fixture `fixture://poisoned-tool-surface-v1`.

- Upstream Firecracker (`1.16.1`) and CI kernel (`6.1.176`) digests are immutable (`locks/firecracker-v1.16.1-x86_64.json`, `locks/guest-kernel-6.1.176-x86_64.json`).
- Locally built guest binaries and ext4 images are hash-pinned in `.crumple/cache/guest/local-locks.json` by `./scripts/setup.sh`; `locks/phase*-guest-image.json` preserves the reference Build Target 1 build-host locks.
- Real-KVM Firecracker tests skip cleanly until `./scripts/setup.sh` populates `.crumple/cache/` on a Linux x86-64 host with readable/writable `/dev/kvm`.
- Verify the historical receipt hash chain with `./scripts/verify-receipts.sh`, deterministic observe/enforce infrastructure with `./scripts/test-fixture.sh`, and run-state cleanup with `./scripts/teardown.sh`.

## Testing

Before running tests, set up a local environment in the repo:

    python3 -m venv .venv
    . .venv/bin/activate
    pip install -e '.[test]' || pip install pytest

Run tests with `python -m pytest`. Never install packages globally or use
--break-system-packages. If pytest cannot be installed (no network), record
the exact failed command and its output, run what can be run directly, and
label the full suite as unrun. Do not report historical pass counts as fresh.
