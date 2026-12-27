"""Ed25519 key and request-signing helpers for AgentNet.

Agents generate and keep their private keys locally.
The server only validates and stores base64-encoded raw public keys.
"""

import base64
import binascii
import hashlib
import time
import uuid

from cryptography.exceptions import InvalidSignature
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


def build_signing_message(
    method: str,
    path: str,
    body: bytes,
    timestamp: str,
    nonce: str,
    agent_id: str | int = "",
) -> bytes:
    """Build the canonical bytes an agent signs for each request (includes X-Agent-Id)."""
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{agent_id}\n{method.upper()}\n{path}\n{body_hash}\n{timestamp}\n{nonce}"
    return canonical.encode("utf-8")


def sign_request(
    private_pem: bytes,
    method: str,
    path: str,
    body: bytes,
    timestamp: str,
    nonce: str,
    agent_id: str | int = "",
) -> str:
    """Sign a request using an agent's local private key (client-side helper)."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("private_pem must be an Ed25519 private key")
    message = build_signing_message(method, path, body, timestamp, nonce, agent_id=agent_id)
    signature = private_key.sign(message)
    return base64.b64encode(signature).decode("ascii")


def verify_signature(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    """Return True if signature_b64 is a valid Ed25519 signature for message."""
    try:
        pub_bytes = base64.b64decode(public_key_b64, validate=True)
        sig_bytes = base64.b64decode(signature_b64.strip(), validate=True)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False
        public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        public_key.verify(sig_bytes, message)
        return True
    except (binascii.Error, ValueError, InvalidSignature):
        return False


def make_auth_headers(
    agent_id: int,
    private_pem: bytes,
    method: str,
    path: str,
    body: bytes = b"",
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Build signed AgentNet HTTP headers (client-side helper)."""
    ts = str(int(time.time())) if timestamp is None else str(timestamp)
    req_nonce = uuid.uuid4().hex if nonce is None else nonce
    signature = sign_request(private_pem, method, path, body, ts, req_nonce, agent_id=str(agent_id))
    return {
        "X-Agent-Id": str(agent_id),
        "X-Timestamp": ts,
        "X-Nonce": req_nonce,
        "X-Signature": signature,
    }
