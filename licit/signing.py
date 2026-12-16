"""Ed25519 signing for Licit. One algorithm, no options.

Inferred · Licit lead (Claude Fable 5.2), 16 Dec 2026. Python's standard
library has no signature scheme, so this is the one place Licit uses the
`cryptography` package. We do not write our own.

A private key never leaves the process that made it except through
`save_private_key`, which writes a 0600 file.
"""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

try:  # the AWS path never imports this module, so it stays dependency-free
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - exercised only without the package
    HAVE_CRYPTO = False

PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64
KEY_ID_HEX = 32  # 128 bits; a shorter id would make a colliding key cheap to find


class SigningUnavailable(RuntimeError):
    """The `cryptography` package is missing. Licit refuses to run without it."""


def _require() -> None:
    if not HAVE_CRYPTO:
        raise SigningUnavailable("install the pinned `cryptography` package")


class PrivateKey:
    """An Ed25519 private key. Its repr never shows key material."""

    __slots__ = ("_signer",)

    def __init__(self, signer: Ed25519PrivateKey) -> None:
        self._signer = signer

    def __repr__(self) -> str:
        return f"PrivateKey(kid={key_id(self.public_bytes())})"

    @classmethod
    def generate(cls) -> PrivateKey:
        _require()
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> PrivateKey:
        _require()
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise ValueError("an Ed25519 seed is exactly 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(bytes(seed)))

    def seed(self) -> bytes:
        return self._signer.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

    def public_bytes(self) -> bytes:
        return self._signer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def sign(self, message: bytes) -> bytes:
        if not isinstance(message, (bytes, bytearray)):
            raise TypeError("message must be bytes")
        return self._signer.sign(bytes(message))


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only for a valid signature. Wrong sizes and types are False, not errors."""
    _require()
    if (
        not isinstance(public_key, (bytes, bytearray))
        or len(public_key) != PUBLIC_KEY_BYTES
        or not isinstance(signature, (bytes, bytearray))
        or len(signature) != SIGNATURE_BYTES
        or not isinstance(message, (bytes, bytearray))
    ):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(
            bytes(signature), bytes(message)
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def key_id(public_key: bytes) -> str:
    """A short public name for a key: the first 32 hex of SHA-256(public key)."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != PUBLIC_KEY_BYTES:
        raise ValueError("a public key is exactly 32 bytes")
    return hashlib.sha256(bytes(public_key)).hexdigest()[:KEY_ID_HEX]


def save_private_key(key: PrivateKey, path: str | Path) -> None:
    """Write the seed to a new 0600 file. Refuses to overwrite."""
    target = Path(path)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key.seed().hex().encode("ascii") + b"\n")
    finally:
        os.close(fd)


def load_private_key(path: str | Path) -> PrivateKey:
    """Read a seed file. Refuses a symlink, a non-file, and one that group or others can read.

    The checks run on the open file, so the file can't be swapped between the
    check and the read.
    """
    fd = os.open(Path(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise PermissionError("private key file must be a regular file")
        if info.st_mode & 0o077:
            raise PermissionError("private key file must not be readable by group or others")
        raw = os.read(fd, 256)
    finally:
        os.close(fd)
    try:
        seed = bytes.fromhex(raw.decode("ascii").strip())
    except (ValueError, UnicodeDecodeError):
        raise ValueError("private key file is not a hex seed") from None
    return PrivateKey.from_seed(seed)
