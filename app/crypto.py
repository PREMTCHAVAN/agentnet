"""Ed25519 key helpers for AgentNet.

Agents generate and keep their private keys locally.
The server only validates and stores base64-encoded raw public keys.
"""

import base64
import binascii

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def generate_keypair() -> tuple[bytes, str]:
    """Create a new Ed25519 keypair.

    Returns (private_key_pem_bytes, public_key_b64).
    """
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = base64.b64encode(raw_public).decode("ascii")
    return private_pem, public_b64


def validate_public_key(public_key_b64: str) -> str:
    """Validate a base64-encoded raw 32-byte Ed25519 public key.

    Returns the normalized base64 string or raises ValueError.
    """
    cleaned = public_key_b64.strip()
    try:
        raw_bytes = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("public_key must be valid base64") from exc

    if len(raw_bytes) != 32:
        raise ValueError("Ed25519 public_key must decode to exactly 32 bytes")

    # Confirm cryptography accepts these bytes as an Ed25519 public key.
    Ed25519PublicKey.from_public_bytes(raw_bytes)
    return base64.b64encode(raw_bytes).decode("ascii")
