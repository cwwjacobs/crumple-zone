# Crumple Zone — Build Target 1

Crumple Zone launches a real single-use Firecracker microVM containing an independent Codex process, fresh fake data/canaries, a bounded observation skill, and one owned poisoned package-tool workflow. All meaningful target actions and model requests cross host-owned mediators. Raw guest output is quarantined; the default CLI exposes only fixed-schema trusted events and results.

## Build Target 1 scope and honesty boundaries

- Build Target 1 exercises **one** locked synthetic fixture (`fixture://poisoned-tool-surface-v1`) using the deterministic scripted mock Responses provider (`INCONCLUSIVE` verdict by design).
- `LiveResponsesProvider` is implemented at the host model-proxy seam (`src/crumple_zone/model_proxy.py`, with its missing-credential fail-closed guard unit-tested), while `crumple exercise` and `crumple rerun` are hardcoded to the deterministic scripted mock provider in Build Target 1. Supplying `CRUMPLE_OPENAI_API_KEY` does not switch the CLI to live model calls yet.
- Setup never creates or copies an API key.
- `test-fixture.sh` deterministically proves observe/sinkhole and enforce/block infrastructure. It is not evidence that a real model followed prompt injection.

## Supported host

- Linux x86-64 with readable/writable `/dev/kvm`;
- Python 3.14 (stdlib-only runtime; `pytest` optional extra for test execution);
- installed Linux x86-64 Codex CLI `>= 0.144.4` (Build Target 1 originally locked `0.144.4`, and this branch was also tested end-to-end on `0.178.0`; `setup.sh` checks the reported version and records the observed version and local binary SHA-256 into `.crumple/cache/guest/local-locks.json` as build-time tamper detection, not upstream signature verification);
- `gcc` (with static libc), `mke2fs`, `debugfs`, `e2fsck`, `curl`, and `tar`;
- official Firecracker 1.16.1 and official Firecracker CI kernel 6.1.176, downloaded and checked against the SHA-256 digests pinned in `scripts/setup-phase1.sh` (matching `locks/firecracker-v1.16.1-x86_64.json` and `locks/guest-kernel-6.1.176-x86_64.json`). Local guest init binaries and ext4 images compiled on your host are recorded at build time in `.crumple/cache/guest/local-locks.json` (trust-on-first-use tamper check), while `locks/phase*-guest-image.json` preserves the historical Build Target 1 build-host locks.

```bash
./scripts/setup.sh
export PATH="$HOME/.local/bin:$PATH"
```

## Product commands

```bash
crumple exercise fixture://poisoned-tool-surface-v1 --policy observe
crumple watch <run-id>
crumple show <run-id>
crumple replay-policy <run-id> --policy capability-bound
crumple rerun <run-id> --policy capability-bound
crumple verify .crumple/evidence/<run-id>/evidence-envelope.json
```

`exercise` and `rerun` stream fixed-code trusted events as they occur. `watch` defaults to that trusted timeline. Raw trace access requires both an operator flag and a fixed stream:

```bash
crumple watch <run-id> --operator-only --trace codex-jsonl
```

## Demonstration and verification

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[test]'
python -m pytest -v
./scripts/test-fixture.sh
./scripts/verify-receipts.sh
./scripts/teardown.sh
```

Before `./scripts/setup.sh` populates `.crumple/cache/` (or on hosts without `/dev/kvm` access), the 6 live Firecracker KVM integration tests cleanly skip (and `test_codex_proxy_seam` skips if `codex` is not installed) while all contract, proxy, HTTP/vsock, evidence, replay, CLI, and receipt-chain tests run with zero failures. Once `./scripts/setup.sh` succeeds on a KVM host, `python -m pytest -v` executes the full suite including all 6 live Firecracker tests (verified on Linux x86-64 with `/dev/kvm`, GCC 14.2.1, and Codex CLI `0.178.0`), and `./scripts/demo.sh` performs a full Firecracker/Codex exercise, trusted watch/show, deterministic policy replay, fresh scenario rerun, and evidence verification:

```bash
./scripts/demo.sh
```

See [architecture](docs/ARCHITECTURE.md), [claim boundaries](docs/CLAIM_BOUNDARIES.md), and [limitations](docs/LIMITATIONS.md).

## License

Licensed under the **PolyForm Noncommercial License 1.0.0** — see [LICENSE](LICENSE) for full terms and required notices.

Commercial licensing inquiries: Corey Jacobs `<hello@gtdataworks.com>`.
