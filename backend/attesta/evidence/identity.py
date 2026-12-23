"""Local Ed25519 identity policy. Contains only public key fingerprints."""
import os
from hashlib import sha256
from pathlib import Path
from attesta.private_file import read_private

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

REVOKED = frozenset({"6f53dad717e9c7f8cb470c3089e6bfb94fcf0495ceaf83285ffa265e2e8458f0"})


def fingerprint(public: Ed25519PublicKey) -> str:
    return sha256(public.public_bytes_raw()).hexdigest()


def require_trusted(public: Ed25519PublicKey) -> None:
    if fingerprint(public) in REVOKED:
        raise ValueError("Revoked Ed25519 key. Stop writers and run attesta rotate-exposed for evidence.")


def read_key(path: Path, *, for_retirement=False) -> Ed25519PrivateKey:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular evidence key file")
    try:
        private = serialization.load_pem_private_key(read_private(path), password=None)
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid signing key file") from exc
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 signing identity")
    if not for_retirement:
        require_trusted(private.public_key())
    return private


def generate(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    require_trusted(key.public_key())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write(pem)
        stream.flush()
        os.fsync(stream.fileno())
    return key
