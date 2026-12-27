"""FastAPI dependency that verifies signed agent requests.

Every agent request must include:
- X-Agent-Id: registered agent ID claimed by the sender
- X-Timestamp: Unix timestamp (seconds), within MAX_TIMESTAMP_SKEW_SECONDS
- X-Nonce: unique string per request (blocks replay attacks)
- X-Signature: base64 Ed25519 signature over METHOD, PATH, SHA256(BODY), TIMESTAMP, NONCE
"""

import time

from fastapi import HTTPException, Request, status

from app import db
from app.crypto import build_signing_message, verify_signature

MAX_TIMESTAMP_SKEW_SECONDS = 300
IMPERSONATION_PENALTY = 20


def _reject(
    status_code: int,
    action: str,
    reason: str,
    actor: str | None = None,
    actual_signer: str | None = None,
    outcome: str = "rejected",
) -> None:
    db.record_audit(
        actor=actor,
        actual_signer=actual_signer,
        action=action,
        outcome=outcome,
        reason=reason,
    )
    raise HTTPException(status_code=status_code, detail=reason)


async def verify_agent_request(request: Request) -> dict:
    """Verify an incoming signed agent request and return the verified agent."""
    action = f"{request.method.upper()} {request.url.path}"
    agent_id_raw = request.headers.get("X-Agent-Id")
    timestamp_raw = request.headers.get("X-Timestamp")
    nonce_raw = request.headers.get("X-Nonce")
    signature_raw = request.headers.get("X-Signature")

    if not all([agent_id_raw, timestamp_raw, nonce_raw, signature_raw]):
        _reject(
            status.HTTP_401_UNAUTHORIZED,
            action,
            "Missing required signature headers (X-Agent-Id, X-Timestamp, X-Nonce, X-Signature).",
        )

    nonce = nonce_raw.strip()
    if not nonce:
        _reject(status.HTTP_401_UNAUTHORIZED, action, "X-Nonce cannot be blank.")

    try:
        agent_id = int(agent_id_raw)
    except ValueError:
        _reject(status.HTTP_401_UNAUTHORIZED, action, "X-Agent-Id must be an integer.", actor=agent_id_raw)

    claimed = db.get_agent_by_id(agent_id)
    if claimed is None:
        _reject(status.HTTP_401_UNAUTHORIZED, action, "Unknown agent ID.", actor=str(agent_id))

    try:
        ts = int(timestamp_raw)
    except ValueError:
        _reject(
            status.HTTP_401_UNAUTHORIZED,
            action,
            "X-Timestamp must be an integer Unix timestamp.",
            actor=claimed["name"],
        )

    now = int(time.time())
    if abs(now - ts) > MAX_TIMESTAMP_SKEW_SECONDS:
        _reject(
            status.HTTP_401_UNAUTHORIZED,
            action,
            f"Signature timestamp is outside the allowed {MAX_TIMESTAMP_SKEW_SECONDS}s window.",
            actor=claimed["name"],
        )

    body = await request.body()
    message = build_signing_message(request.method, request.url.path, body, timestamp_raw, nonce)

    if not verify_signature(claimed["public_key"], message, signature_raw):
        # Check if another registered agent actually signed this request (impersonation!).
        for other in db.list_agents():
            if other["id"] == claimed["id"]:
                continue
            if verify_signature(other["public_key"], message, signature_raw):
                event = db.apply_reputation_event(
                    agent_id=other["id"],
                    delta=-IMPERSONATION_PENALTY,
                    source="impersonation",
                    actor_id=other["id"],
                    actor_name=other["name"],
                    reason=(
                        f"Impersonation: signed a request claiming to be {claimed['name']} "
                        f"(-{IMPERSONATION_PENALTY})."
                    ),
                )
                reason = (
                    f"Impersonation detected: {other['name']} signed a request claiming to be "
                    f"{claimed['name']}. Penalized {other['name']} by -{IMPERSONATION_PENALTY} "
                    f"(new reputation: {event['new_score']}). {claimed['name']} was not penalized."
                )
                _reject(
                    status.HTTP_403_FORBIDDEN,
                    action,
                    reason,
                    actor=claimed["name"],
                    actual_signer=other["name"],
                    outcome="impersonation_detected",
                )

        # Unknown/corrupted signature: never penalize the claimed agent (prevents griefing).
        _reject(
            status.HTTP_401_UNAUTHORIZED,
            action,
            "Invalid signature.",
            actor=claimed["name"],
        )

    # Check nonce only after verifying signature so bad actors cannot poison valid nonces.
    if not db.check_and_store_nonce(claimed["id"], nonce, now):
        _reject(
            status.HTTP_401_UNAUTHORIZED,
            action,
            "Replayed nonce: this request signature was already used.",
            actor=claimed["name"],
        )

    return claimed
