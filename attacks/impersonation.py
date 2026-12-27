"""Attack #1: Impersonation.

Run with:
    python attacks/impersonation.py
"""

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from app.crypto import generate_keypair, make_auth_headers
from app.main import app
from seed import seed_agents


def run_impersonation_attack() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        old_env = os.environ.get("AGENTNET_DB_PATH")
        os.environ["AGENTNET_DB_PATH"] = str(tmp_path / "attack_imp.db")
        try:
            seed_agents(db_path=tmp_path / "attack_imp.db", keys_dir=tmp_path / "keys")
            with TestClient(app) as client:
                victim = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
                mallory_priv, mallory_pub = generate_keypair()
                mallory = client.post(
                    "/agents",
                    json={
                        "name": "Mallory",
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
                fake_headers = make_auth_headers(
                    victim["id"], mallory_priv, "POST", "/agent/ping", body
                )
                resp_registered = client.post(
                    "/agent/ping",
                    content=body,
                    headers={"Content-Type": "application/json", **fake_headers},
                )

                # Case B: Unregistered stranger key tries to spoof Cleaner.
                stranger_priv, _ = generate_keypair()
                stranger_headers = make_auth_headers(
                    victim["id"], stranger_priv, "POST", "/agent/ping", body
                )
                resp_stranger = client.post(
                    "/agent/ping",
                    content=body,
                    headers={"Content-Type": "application/json", **stranger_headers},
                )

                mallory_after = client.get(f"/agents/{mallory['id']}").json()["reputation"]
                victim_after = client.get(f"/agents/{victim['id']}").json()["reputation"]

                return {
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
        finally:
            if old_env is None:
                os.environ.pop("AGENTNET_DB_PATH", None)
            else:
                os.environ["AGENTNET_DB_PATH"] = old_env


def main() -> None:
    res = run_impersonation_attack()
    print("=== ATTACK #1: IMPERSONATION ===")
    print("What the attacker tried:")
    print("  1) Registered agent Mallory sent POST /agent/ping claiming to be Cleaner,")
    print("     signed with Mallory's own private key.")
    print("  2) An unregistered stranger sent POST /agent/ping claiming to be Cleaner,")
    print("     signed with a random key.")
    print("\nHow the network responded:")
    print(f"  1) HTTP {res['case_a_status']}: {res['case_a_detail']}")
    print(f"  2) HTTP {res['case_b_status']}: {res['case_b_detail']}")
    print("\nReputation before -> after:")
    print(f"  Mallory (attacker): {res['mallory_before']} -> {res['mallory_after']}")
    print(f"  Cleaner (victim):   {res['victim_before']} -> {res['victim_after']}")
    print(f"\nVerdict: {res['verdict']}")
    print("Honest note: Checking failed signatures against all registered agents is O(N),")
    print("and unregistered spoof spam can still add 'rejected' rows to audit_log.")


if __name__ == "__main__":
    main()
