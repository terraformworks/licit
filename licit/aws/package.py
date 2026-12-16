"""Build the release tarball the Licit server installs from.

Inferred · Licit aws builder (Claude Opus 5.5), 16 Dec 2026. Contract in `licit/V0.md`.
`build(dest_path)` writes `licit.tar.gz` holding `core/`, `connectors/`, `trial/` (which `core` imports) and `licit/`
from the gateway root, without tests or bytecode. The output is byte-for-byte
reproducible: names sorted, mtime 0, owner root:root (uid and gid 0), mode 0644, and a
gzip header with mtime 0 and no file name. So the same tree always makes the same bytes,
and the same SHA-256 (`sha256(path)`), on any computer.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

GATEWAY_ROOT = Path(__file__).resolve().parents[2]
FOLDERS = ("core", "connectors", "trial", "licit")
SKIP_DIRS = {"tests", "__pycache__", ".pytest_cache", ".mypy_cache"}
SKIP_SUFFIXES = (".pyc", ".pyo")
SKIP_NAMES = {".DS_Store"}


def _skip(rel: Path) -> bool:
    if any(part in SKIP_DIRS for part in rel.parts[:-1]):
        return True
    name = rel.name
    if name in SKIP_DIRS or name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES):
        return True
    return name.startswith("test_") and name.endswith(".py")


def files(root: Path = GATEWAY_ROOT) -> list[Path]:
    """Every file that goes in the bundle, relative to the gateway root, sorted."""
    out: list[Path] = []
    for folder in FOLDERS:
        base = root / folder
        if not base.is_dir():
            raise FileNotFoundError(f"missing folder {folder}/ under the gateway root")
        for p in base.rglob("*"):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(root)
                if not _skip(rel):
                    out.append(rel)
    return sorted(out, key=lambda r: r.as_posix())


def build(dest_path: str | Path, *, root: str | Path = GATEWAY_ROOT) -> Path:
    root = Path(root)
    dest = Path(dest_path)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel in files(root):
            data = (root / rel).read_bytes()
            info = tarfile.TarInfo(rel.as_posix())
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.type = tarfile.REGTYPE
            info.pax_headers = {}
            tar.addfile(info, io.BytesIO(data))
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0, compresslevel=9) as gz:
            gz.write(raw.getvalue())
    return dest


def sha256(path: str | Path) -> str:
    """Lowercase hex SHA-256 of a file, the same form `sha256sum` prints."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
