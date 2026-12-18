"""Local guest-image lock management with fail-closed fallback to reference Build Target 1 locks."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any


LOCAL_GUEST_LOCK_SCHEMA = "local-guest-lock.v1"
LOCAL_GUEST_LOCK_FILENAME = "local-locks.json"
MIN_CODEX_CLI_VERSION = (0, 144, 4)
_HEX64 = re.compile(r"[a-f0-9]{64}")
_CODEX_VERSION_RE = re.compile(r"^(?:codex-cli\s+)?(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9._-]+))?(?:\+[A-Za-z0-9._-]+)?$")

REFERENCE_LOCKS = {
    "phase1": "locks/phase1-guest-image.json",
    "phase2": "locks/phase2-guest-image.json",
    "phase3": "locks/phase3-guest-image.json",
}

ROOTFS_TO_PHASE = {
    "rootfs-phase1.ext4": "phase1",
    "rootfs-phase2.ext4": "phase2",
    "rootfs-phase3.ext4": "phase3",
}


class GuestLockError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_codex_version(raw: str) -> tuple[int, int, int]:
    match = _CODEX_VERSION_RE.fullmatch(raw.strip())
    if match is None:
        raise GuestLockError("CODEX_VERSION_INVALID")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def validate_codex_version(raw: str) -> str:
    match = _CODEX_VERSION_RE.fullmatch(raw.strip())
    if match is None:
        raise GuestLockError("CODEX_VERSION_INVALID")
    parsed = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    prerelease = match.group(4)
    if parsed < MIN_CODEX_CLI_VERSION or (parsed == MIN_CODEX_CLI_VERSION and prerelease is not None):
        raise GuestLockError("CODEX_VERSION_UNSUPPORTED")
    suffix = f"-{prerelease}" if prerelease else ""
    return f"{parsed[0]}.{parsed[1]}.{parsed[2]}{suffix}"


def load_local_guest_lock(lock_path: Path) -> dict[str, Any] | None:
    if not lock_path.is_file():
        return None
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GuestLockError("LOCAL_GUEST_LOCK_INVALID") from exc
    if not isinstance(data, dict) or data.get("schema_version") != LOCAL_GUEST_LOCK_SCHEMA:
        raise GuestLockError("LOCAL_GUEST_LOCK_INVALID")
    artifacts = data.get("artifacts")
    if not isinstance(artifacts, dict):
        raise GuestLockError("LOCAL_GUEST_LOCK_INVALID")
    for name, digest in artifacts.items():
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            raise GuestLockError("LOCAL_GUEST_LOCK_INVALID")
        if not isinstance(digest, str) or _HEX64.fullmatch(digest) is None:
            raise GuestLockError("LOCAL_GUEST_LOCK_INVALID")
    return data


def load_reference_rootfs_sha256(reference_lock_path: Path) -> str:
    try:
        data = json.loads(reference_lock_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GuestLockError("REFERENCE_GUEST_LOCK_INVALID") from exc
    digest = data.get("rootfs_sha256") if isinstance(data, dict) else None
    if not isinstance(digest, str) or _HEX64.fullmatch(digest) is None:
        raise GuestLockError("REFERENCE_GUEST_LOCK_INVALID")
    return digest


def resolve_expected_rootfs_sha256(
    base_rootfs: Path,
    *,
    reference_lock_path: Path | None = None,
    fallback_sha256: str | None = None,
) -> str:
    local_lock = load_local_guest_lock(base_rootfs.parent / LOCAL_GUEST_LOCK_FILENAME)
    if local_lock is not None and base_rootfs.name in local_lock["artifacts"]:
        return local_lock["artifacts"][base_rootfs.name]
    if reference_lock_path is not None and reference_lock_path.is_file():
        return load_reference_rootfs_sha256(reference_lock_path)
    if fallback_sha256 is not None:
        if _HEX64.fullmatch(fallback_sha256) is None:
            raise GuestLockError("GUEST_ROOTFS_LOCK_INVALID")
        return fallback_sha256
    raise GuestLockError("GUEST_ROOTFS_LOCK_MISSING")


def record_local_guest_lock(
    guest_dir: Path,
    phase: str,
    artifacts: dict[str, Path],
    toolchain: dict[str, str],
) -> Path:
    if phase not in REFERENCE_LOCKS:
        raise GuestLockError("LOCAL_GUEST_PHASE_INVALID")
    guest_dir = guest_dir.resolve()
    guest_dir.mkdir(parents=True, exist_ok=True)
    lock_path = guest_dir / LOCAL_GUEST_LOCK_FILENAME
    existing = load_local_guest_lock(lock_path)
    data: dict[str, Any] = existing if existing is not None else {
        "schema_version": LOCAL_GUEST_LOCK_SCHEMA,
        "architecture": "x86_64",
        "reference_locks": dict(REFERENCE_LOCKS),
        "toolchain": {},
        "artifacts": {},
        "phases": {},
    }
    if not isinstance(data.get("toolchain"), dict):
        data["toolchain"] = {}
    if not isinstance(data.get("phases"), dict):
        data["phases"] = {}

    phase_entry: dict[str, str] = {}
    for name, path in sorted(artifacts.items()):
        resolved = path.resolve()
        if not resolved.is_file():
            raise GuestLockError("LOCAL_GUEST_ARTIFACT_MISSING")
        digest = sha256_file(resolved)
        data["artifacts"][name] = digest
        phase_entry[name] = digest
    for key, value in sorted(toolchain.items()):
        data["toolchain"][key] = value
    data["phases"][phase] = phase_entry

    encoded = json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    temp_path = guest_dir / f".{LOCAL_GUEST_LOCK_FILENAME}.tmp.{os.getpid()}"
    temp_path.write_text(encoded, encoding="utf-8")
    os.chmod(temp_path, 0o600)
    os.replace(temp_path, lock_path)
    verify_local_guest_lock(guest_dir, list(artifacts.keys()))
    return lock_path


def verify_local_guest_lock(guest_dir: Path, required_artifacts: list[str] | None = None) -> dict[str, Any]:
    guest_dir = guest_dir.resolve()
    lock_path = guest_dir / LOCAL_GUEST_LOCK_FILENAME
    data = load_local_guest_lock(lock_path)
    if data is None:
        raise GuestLockError("LOCAL_GUEST_LOCK_MISSING")
    targets = required_artifacts if required_artifacts else sorted(data["artifacts"].keys())
    if not targets:
        raise GuestLockError("LOCAL_GUEST_LOCK_EMPTY")
    for name in targets:
        expected = data["artifacts"].get(name)
        if expected is None:
            raise GuestLockError("LOCAL_GUEST_ARTIFACT_UNLOCKED")
        candidate = guest_dir / name
        if not candidate.is_file():
            raise GuestLockError("LOCAL_GUEST_ARTIFACT_MISSING")
        if sha256_file(candidate) != expected:
            raise GuestLockError("LOCAL_GUEST_ARTIFACT_HASH_MISMATCH")
    return data


def _parse_kv(items: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise GuestLockError("LOCK_ARGUMENT_INVALID")
        key, value = item.split("=", 1)
        if not key:
            raise GuestLockError("LOCK_ARGUMENT_INVALID")
        parsed[key] = value
    return parsed


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crumple-guest-locks")
    commands = parser.add_subparsers(dest="command", required=True)

    check_codex = commands.add_parser("check-codex-version")
    check_codex.add_argument("version_output")

    record = commands.add_parser("record")
    record.add_argument("--guest-dir", required=True)
    record.add_argument("--phase", choices=sorted(REFERENCE_LOCKS), required=True)
    record.add_argument("--artifact", action="append", default=[])
    record.add_argument("--toolchain", action="append", default=[])

    verify = commands.add_parser("verify")
    verify.add_argument("--guest-dir", required=True)
    verify.add_argument("--require", action="append", default=[])

    args = parser.parse_args(argv)
    try:
        if args.command == "check-codex-version":
            print(validate_codex_version(args.version_output))
            return 0
        if args.command == "record":
            raw_artifacts = _parse_kv(args.artifact)
            artifacts = {name: Path(value) for name, value in raw_artifacts.items()}
            toolchain = _parse_kv(args.toolchain)
            lock_path = record_local_guest_lock(Path(args.guest_dir), args.phase, artifacts, toolchain)
            print(str(lock_path))
            return 0
        if args.command == "verify":
            verify_local_guest_lock(Path(args.guest_dir), args.require or None)
            print("LOCAL_GUEST_LOCK_VERIFIED")
            return 0
    except GuestLockError as exc:
        print(exc.code, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(_main())
