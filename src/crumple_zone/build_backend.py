"""Small stdlib-only PEP 517 / PEP 660 backend for the pinned Build Target 1 package."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path


NAME = "crumple_zone"
VERSION = "0.1.0"
DIST_INFO = f"{NAME}-{VERSION}.dist-info"


def get_requires_for_build_wheel(_config_settings=None):
    return []


def get_requires_for_build_sdist(_config_settings=None):
    return []


def get_requires_for_build_editable(_config_settings=None):
    return []


def prepare_metadata_for_build_wheel(metadata_directory, _config_settings=None):
    return _write_metadata(metadata_directory, Path.cwd())


def prepare_metadata_for_build_editable(metadata_directory, _config_settings=None):
    return _write_metadata(metadata_directory, Path.cwd())


def build_wheel(wheel_directory, _config_settings=None, _metadata_directory=None):
    root = Path.cwd()
    filename = f"{NAME}-{VERSION}-py3-none-any.whl"
    destination = Path(wheel_directory) / filename
    files: dict[str, bytes] = {}
    for path in sorted((root / "src/crumple_zone").glob("*.py")):
        files[f"crumple_zone/{path.name}"] = path.read_bytes()
    _write_wheel_archive(destination, files, _metadata_files(root))
    return filename


def build_editable(wheel_directory, _config_settings=None, _metadata_directory=None):
    root = Path.cwd().resolve()
    filename = f"{NAME}-{VERSION}-py3-none-any.whl"
    destination = Path(wheel_directory) / filename
    files: dict[str, bytes] = {
        f"{NAME}.pth": (str((root / "src").resolve()) + "\n").encode("utf-8"),
    }
    _write_wheel_archive(destination, files, _metadata_files(root))
    return filename


def build_sdist(sdist_directory, _config_settings=None):
    root = Path.cwd()
    filename = f"crumple_zone-{VERSION}.tar.gz"
    destination = Path(sdist_directory) / filename
    admitted = [
        root / "pyproject.toml",
        root / "LICENSE",
        root / "README.md",
        *sorted((root / "src/crumple_zone").glob("*.py")),
    ]
    with tarfile.open(destination, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        for path in admitted:
            if path.is_file():
                archive.add(path, arcname=f"crumple_zone-{VERSION}/{path.relative_to(root)}", recursive=False)
    return filename


def _write_metadata(metadata_directory: str | Path, root: Path) -> str:
    destination = Path(metadata_directory) / DIST_INFO
    destination.mkdir(parents=True, exist_ok=False)
    for name, data in _metadata_files(root).items():
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return DIST_INFO


def _write_wheel_archive(destination: Path, files: dict[str, bytes], metadata: dict[str, bytes]) -> None:
    archive_files = dict(files)
    for name, data in metadata.items():
        archive_files[f"{DIST_INFO}/{name}"] = data
    record_path = f"{DIST_INFO}/RECORD"
    record = io.StringIO()
    writer = csv.writer(record, lineterminator="\n")
    for path, data in archive_files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        writer.writerow([path, f"sha256={digest}", len(data)])
    writer.writerow([record_path, "", ""])
    archive_files[record_path] = record.getvalue().encode("utf-8")
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as wheel:
        for path, data in archive_files.items():
            info = zipfile.ZipInfo(path, (2026, 7, 15, 5, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            wheel.writestr(info, data)


def _metadata_files(root: Path) -> dict[str, bytes]:
    readme_path = root / "README.md"
    readme = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else ""
    license_path = root / "LICENSE"
    headers = [
        "Metadata-Version: 2.4",
        "Name: crumple-zone",
        f"Version: {VERSION}",
        "Summary: Host-enforced evidence chamber for bounded tool-using agent exercises",
        "Author-email: Corey Jacobs <hello@gtdataworks.com>",
        "License-Expression: PolyForm-Noncommercial-1.0.0",
    ]
    files: dict[str, bytes] = {
        "WHEEL": b"Wheel-Version: 1.0\nGenerator: crumple-stdlib-backend.v1\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        "entry_points.txt": b"[console_scripts]\ncrumple = crumple_zone.cli:main\n",
    }
    if license_path.is_file():
        headers.append("License-File: LICENSE")
        files["licenses/LICENSE"] = license_path.read_bytes()
    headers.extend([
        "Requires-Python: >=3.14",
        "Description-Content-Type: text/markdown",
        "Provides-Extra: test",
        'Requires-Dist: pytest; extra == "test"',
    ])
    metadata_text = "\n".join(headers) + "\n\n" + readme
    files["METADATA"] = metadata_text.encode("utf-8")
    return files
