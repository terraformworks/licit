"""Build the release tarball the Licit server installs from.

Inferred · Licit aws builder (Claude Opus 5.5), 16 Dec 2026. Contract in `licit/V0.md`.
`build(dest_path)` writes `licit.tar.gz` holding `core/`, `connectors/`, `trial/` (which `core` imports) and `licit/`
from the gateway root, without tests or bytecode.

Only files git tracks go in (`git ls-files`), so a stray file in a working folder (a dev
home, an `.env`, a key) is never picked up. And any file that looks like a key, a token,
a database, a sealed safe slot or a runtime config stops the build with an error, even if
it is tracked. A folder that is not a git checkout can't be packaged. The output is byte-for-byte
reproducible: names sorted, mtime 0, owner root:root (uid and gid 0), mode 0644, and a
gzip header with mtime 0 and no file name. So the same tree always makes the same bytes,
and the same SHA-256 (`sha256(path)`), on any computer.
"""

from __future__ import annotations

import fnmatch
import gzip
import hashlib
import io
import subprocess
import tarfile
from pathlib import Path

GATEWAY_ROOT = Path(__file__).resolve().parents[2]
FOLDERS = ("core", "connectors", "trial", "licit")
SKIP_DIRS = {"tests", "__pycache__", ".pytest_cache", ".mypy_cache"}
SKIP_SUFFIXES = (".pyc", ".pyo")
SKIP_NAMES = {".DS_Store"}
# Names that must never ship. Matched case-insensitively against each file name.
SECRET_PATTERNS = (
    "*.key", "*.pem", "*.p12", "*.pfx", "*.token", "*.sealed", "*.sqlite", "*.sqlite-*",
    "*.sqlite3", "*.db", "*.db-*", ".env", ".env.*", "*.env", "config.json", "*.local.json",
    "*.secret", "*.secrets", "id_rsa*", "id_ed25519*", "*.kdbx", ".netrc", ".npmrc", ".pypirc",
)
# What a release is made of. Anything else tracked in these folders stops the build.
SOURCE_SUFFIXES = (".py", ".json", ".sh", ".md", ".html", ".js", ".mjs", ".css", ".txt", ".svg")


class PackageError(ValueError):
    """The bundle would include something it must not, or the tree can't be read."""


def looks_secret(rel: Path) -> bool:
    name = rel.name.lower()
    return any(fnmatch.fnmatchcase(name, pat) for pat in SECRET_PATTERNS)


def tracked(root: Path) -> set[str]:
    """Paths git tracks under the bundled folders, relative to `root`, as posix text."""
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--", *FOLDERS],
            capture_output=True, check=True, timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise PackageError("package needs a git checkout; run it from the repository") from None
    return {p for p in out.decode("utf-8", "surrogateescape").split("\0") if p}


def _skip(rel: Path) -> bool:
    if any(part in SKIP_DIRS for part in rel.parts[:-1]):
        return True
    name = rel.name
    if name in SKIP_DIRS or name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES):
        return True
    return name.startswith("test_") and name.endswith(".py")


def files(root: Path = GATEWAY_ROOT) -> list[Path]:
    """Every file that goes in the bundle, relative to the gateway root, sorted.

    Only tracked files; untracked ones are left out. Raises `PackageError` if a file
    that would go in looks like a secret or is not source.
    """
    root = Path(root)
    for folder in FOLDERS:
        if not (root / folder).is_dir():
            raise FileNotFoundError(f"missing folder {folder}/ under the gateway root")
    known = tracked(root)
    out: list[Path] = []
    for folder in FOLDERS:
        for p in (root / folder).rglob("*"):
            if not p.is_file() or p.is_symlink():
                continue
            rel = p.relative_to(root)
            if _skip(rel) or rel.as_posix() not in known:
                continue
            if looks_secret(rel):
                raise PackageError(f"refusing to package {rel.as_posix()}: it looks like a key, token or database")
            if any(part.startswith(".") for part in rel.parts) or not rel.name.endswith(SOURCE_SUFFIXES):
                raise PackageError(f"refusing to package {rel.as_posix()}: not a source file")
            out.append(rel)
    if not out:
        raise PackageError("no tracked files to package; run it from the repository")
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
