"""Ed25519 manifest signing.

The server signs a canonical JSON manifest. Devices hold only the public key and verify
the signature, then verify the SHA-256 of the downloaded image against the manifest
before installing.
"""

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class SigningError(RuntimeError):
    pass


def canonical(manifest: dict) -> bytes:
    """Deterministic encoding: sorted keys, no whitespace, UTF-8."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


def load_private_key(b64: str) -> Ed25519PrivateKey:
    try:
        raw = base64.b64decode(b64, validate=True)
        if len(raw) != 32:
            raise ValueError
        return Ed25519PrivateKey.from_private_bytes(raw)
    except Exception as exc:
        raise SigningError(
            "OTA_SIGNING_KEY must be a base64-encoded 32-byte Ed25519 key (run ./entry.sh keygen)"
        ) from exc


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def sign(key: Ed25519PrivateKey, manifest: dict) -> str:
    return base64.b64encode(key.sign(canonical(manifest))).decode()


def verify(public_b64: str, manifest: dict, signature_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64))
        pub.verify(base64.b64decode(signature_b64), canonical(manifest))
        return True
    except (InvalidSignature, ValueError):
        return False


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
