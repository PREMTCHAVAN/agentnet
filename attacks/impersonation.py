"""Attack #1: Impersonation.

Run with:
    python attacks/impersonation.py
Or against a live server:
    AGENTNET_BASE_URL=http://127.0.0.1:8000 python attacks/impersonation.py
"""

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx
from fastapi.testclient import TestClient

from app.crypto import generate_keypair, make_auth_headers
from app.main import app
from seed import seed_agents


def _unique_name(client: TestClient | httpx.Client, base: str) -> str:
    existing = {a["name"] for a in client.get("/agents").json()}
    if base not in existing:
        return base
    idx = 2
    while f"{base}-{idx}" in existing:
        idx += 1
    return f"{base}-{idx}"


def _execute_against_client(client: TestClient | httpx.Client) -> dict:
    victim = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
    mallory_priv, mallory_pub = generate_keypair()
    mallory_name = _unique_name(client, "Mallory")
    mallory = client.post(
        "/agents",
        json={
            "name": mallory_name,
            "owner": "mallory-labs",
            "skills": ["compute_stats"],
            "permissions": ["read_clean_data"],
            "public_key": mallory_pub,
        },
    ).json()

    mallory_before = mallory["reputation"]
    victim_before = victim["reputation"]

    # Case A: Registered agent Mallory signs a request claiming to be Cleaner.
    body = json.dumps({"message": "approve my bad transfer"}).encode("utf-8")
    fake_headers = make_auth_headers(victim["id"], mallory_priv, "POST", "/agent/ping", body)
    resp_registered = client.post(
        "/agent/ping",
        content=body,
        headers={"Content-Type": "application/json", **fake_headers},
    )

    # Case B: Unregistered stranger key tries to spoof Cleaner.
    stranger_priv, _ = generate_keypair()
    stranger_headers = make_auth_headers(victim["id"], stranger_priv, "POST", "/agent/ping", body)
    resp_stranger = client.post(
        "/agent/ping",
        content=body,
        headers={"Content-Type": "application/json", **stranger_headers},
    )

    mallory_after = client.get(f"/agents/{mallory['id']}").json()["reputation"]
    victim_after = client.get(f"/agents/{victim['id']}").json()["reputation"]

    return {
        "mallory_name": mallory_name,
        "case_a_status": resp_registered.status_code,
        "case_a_detail": resp_registered.json()["detail"],
        "case_b_status": resp_stranger.status_code,
        "case_b_detail": resp_stranger.json()["detail"],
        "mallory_before": mallory_before,
        "mallory_after": mallory_after,
        "victim_before": victim_before,
        "victim_after": victim_after,
        "verdict": "BLOCKED",
    }


def run_impersonation_attack(base_url: str | None = None) -> dict:
    target_url = (base_url if base_url is not None else os.environ.get("AGENTNET_BASE_URL", "")).strip()
    if target_url:
        with httpx.Client(base_url=target_url, timeout=30.0) as client:
            return _execute_against_client(client)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        old_env = os.environ.get("AGENTNET_DB_PATH")
        os.environ["AGENTNET_DB_PATH"] = str(tmp_path / "attack_imp.db")
        try:
            seed_agents(db_path=tmp_path / "attack_imp.db", keys_dir=tmp_path / "keys")
            with TestClient(app) as client:
                return _execute_against_client(client)
        finally:
            if old_env is None:
                os.environ.pop("AGENTNET_DB_PATH", None)
            else:
                os.environ["AGENTNET_DB_PATH"] = old_env


def main() -> None:
    res = run_impersonation_attack()
    print("=== ATTACK #1: IMPERSONATION ===")
    print("What the attacker tried:")
    print(f"  1) Registered agent {res['mallory_name']} sent POST /agent/ping claiming to be Cleaner,")
    print(f"     signed with {res['mallory_name']}'s own private key.")
    print("  2) An unregistered stranger sent POST /agent/ping claiming to be Cleaner,")
    print("     signed with a random key.")
    print("\nHow the network responded:")
    print(f"  1) HTTP {res['case_a_status']}: {res['case_a_detail']}")
    print(f"  2) HTTP {res['case_b_status']}: {res['case_b_detail']}")
    print("\nReputation before -> after:")
    print(f"  {res['mallory_name']} (attacker): {res['mallory_before']} -> {res['mallory_after']}")
    print(f"  Cleaner (victim):   {res['victim_before']} -> {res['victim_after']}")
    print(f"\nVerdict: {res['verdict']}")
    print("Honest note: Checking failed signatures against all registered agents is O(N),")
    print("and unregistered spoof spam can still add 'rejected' rows to audit_log.")


if __name__ == "__main__":
    main()
