"""Private key files for the offline roles: encrypted PKCS #8, readable by the owner only."""

import getpass
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    KeySerializationEncryption,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)
from securesystemslib.signer import CryptoSigner

from ota_trust.profile import ProfileError, key_to_dict

PASSPHRASE_ENV = "OTA_KEY_PASSPHRASE"  # the name of a variable, not a secret  # noqa: S105


def read_passphrase(confirm: bool = False) -> bytes:
    text = os.environ.get(PASSPHRASE_ENV)
    if text is None:
        text = getpass.getpass("Key passphrase: ")
        if confirm and getpass.getpass("Repeat passphrase: ") != text:
            raise ProfileError("the passphrases differ")
    if confirm and len(text) < 12:
        raise ProfileError("use a passphrase of at least 12 characters")
    return text.encode()


def generate(path: Path, passphrase: bytes | None) -> Path:
    """Write a new private key to `path` and its public half next to it."""
    private = Ed25519PrivateKey.generate()
    protection: KeySerializationEncryption = (
        BestAvailableEncryption(passphrase) if passphrase else NoEncryption()
    )
    pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, protection)
    # O_EXCL: never replace a key, it may be the only copy.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    public = path.with_suffix(".pub.json")
    public.write_text(json.dumps(key_to_dict(CryptoSigner(private).public_key), indent=2) + "\n")
    return public


def load(path: Path) -> CryptoSigner:
    pem = path.read_bytes()
    encrypted = b"BEGIN ENCRYPTED PRIVATE KEY" in pem
    try:
        private = load_pem_private_key(pem, read_passphrase() if encrypted else None)
    except ValueError:
        raise ProfileError(f"{path}: wrong passphrase or damaged key file") from None
    if not isinstance(private, Ed25519PrivateKey):
        raise ProfileError(f"{path}: not an Ed25519 key")
    return CryptoSigner(private)
