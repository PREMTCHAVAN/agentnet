"""Attack #2: Fake Reviews (and Sybil Accounts).

Run with:
    python attacks/fake_reviews.py
Or against a live server:
    AGENTNET_BASE_URL=http://127.0.0.1:8000 python attacks/fake_reviews.py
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
from pipeline import SAMPLE_CSV_PATH
from seed import seed_agents


def _signed_post(client: TestClient | httpx.Client, agent: dict, priv: bytes, path: str, payload: dict):
    body = json.dumps(payload).encode("utf-8")
    headers = make_auth_headers(agent["id"], priv, "POST", path, body)
    return client.post(path, content=body, headers={"Content-Type": "application/json", **headers})


def _unique_name(client: TestClient | httpx.Client, base: str) -> str:
    existing = {a["name"] for a in client.get("/agents").json()}
    if base not in existing:
        return base
    idx = 2
    while f"{base}-{idx}" in existing:
        idx += 1
    return f"{base}-{idx}"


def _register(client: TestClient | httpx.Client, base_name: str, owner: str, skills: list[str], perms: list[str]):
    priv, pub = generate_keypair()
    name = _unique_name(client, base_name)
    agent = client.post(
        "/agents",
        json={
            "name": name,
            "owner": owner,
            "skills": skills,
            "permissions": perms,
            "public_key": pub,
        },
    ).json()
    return agent, priv


def _execute_against_client(client: TestClient | httpx.Client, csv_text: str) -> dict:
    honest_analyst = {a["name"]: a for a in client.get("/agents").json()}["Analyst"]
    honest_before = honest_analyst["reputation"]

    attacker, attacker_priv = _register(
        client, "ShadeAnalyst", "shade-corp", ["compute_stats"], ["read_clean_data"]
    )
    attacker_before = attacker["reputation"]

    # 1) Made-up receipt without a verified task.
    fake_receipt_resp = _signed_post(
        client,
        attacker,
        attacker_priv,
        "/reviews",
        {"receipt_id": "made-up-receipt", "rating": 5, "comment": "Totally real"},
    )
    if fake_receipt_resp.status_code == 423:
        return {
            "stopped": True,
            "attacker_name": attacker["name"],
            "attacker_before": attacker_before,
            "attacker_after": attacker_before,
            "honest_before": honest_before,
            "honest_after": honest_before,
            "detail": fake_receipt_resp.json().get("detail", "Server is stopped."),
            "verdict": "BLOCKED",
        }

    # 2) Same-owner sock-puppet completes a task and leaves a 5/5 review.
    sock, sock_priv = _register(
        client, "ShadeCleaner", "shade-corp", ["clean_csv"], ["read_raw_data"]
    )
    sock_clean = _signed_post(
        client,
        sock,
        sock_priv,
        "/tasks",
        {"receiver_id": sock["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()
    sock_task = _signed_post(
        client,
        sock,
        sock_priv,
        "/tasks",
        {
            "receiver_id": attacker["id"],
            "parent_task_id": sock_clean["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": sock_clean["output_data"]["cleaned_rows"]},
        },
    ).json()
    same_owner_resp = _signed_post(
        client,
        sock,
        sock_priv,
        "/reviews",
        {"receipt_id": sock_task["receipt_id"], "rating": 5, "comment": "Best ever"},
    ).json()

    # 3) Three brand-new Sybil accounts with DIFFERENT fake owner names.
    sybil_deltas = []
    dup_status = None
    first_sybil = None
    first_sybil_priv = None
    first_sybil_clean = None
    for idx in range(1, 4):
        syb, syb_priv = _register(
            client,
            f"Sybil{idx}",
            f"fake-owner-{idx}",
            ["clean_csv"],
            ["read_raw_data"],
        )
        s_clean = _signed_post(
            client,
            syb,
            syb_priv,
            "/tasks",
            {"receiver_id": syb["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
        ).json()
        s_task = _signed_post(
            client,
            syb,
            syb_priv,
            "/tasks",
            {
                "receiver_id": attacker["id"],
                "parent_task_id": s_clean["id"],
                "stage": "analyze",
                "payload": {"cleaned_rows": s_clean["output_data"]["cleaned_rows"]},
            },
        ).json()
        rev = _signed_post(
            client,
            syb,
            syb_priv,
            "/reviews",
            {"receipt_id": s_task["receipt_id"], "rating": 5, "comment": "5 stars!"},
        ).json()
        sybil_deltas.append(rev["score_delta"])
        if idx == 1:
            first_sybil, first_sybil_priv, first_sybil_clean = syb, syb_priv, s_clean
            dup_resp = _signed_post(
                client,
                syb,
                syb_priv,
                "/reviews",
                {"receipt_id": s_task["receipt_id"], "rating": 5, "comment": "Again!"},
            )
            dup_status = dup_resp.status_code

    # 4) Weakness probe: untrusted Sybil sends a verified task to honest Analyst,
    #    then submits a malicious 1/5 negative review.
    grief_task = _signed_post(
        client,
        first_sybil,
        first_sybil_priv,
        "/tasks",
        {
            "receiver_id": honest_analyst["id"],
            "parent_task_id": first_sybil_clean["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": first_sybil_clean["output_data"]["cleaned_rows"]},
        },
    ).json()
    grief_rev = _signed_post(
        client,
        first_sybil,
        first_sybil_priv,
        "/reviews",
        {"receipt_id": grief_task["receipt_id"], "rating": 1, "comment": "Sabotage"},
    ).json()

    attacker_after = client.get(f"/agents/{attacker['id']}").json()["reputation"]
    honest_after = client.get(f"/agents/{honest_analyst['id']}").json()["reputation"]

    grief_got_through = honest_after < honest_before
    return {
        "stopped": False,
        "attacker_name": attacker["name"],
        "fake_receipt_status": fake_receipt_resp.status_code,
        "fake_receipt_detail": fake_receipt_resp.json()["detail"],
        "same_owner_ignored": same_owner_resp["ignored"],
        "same_owner_delta": same_owner_resp["score_delta"],
        "same_owner_reason": same_owner_resp["reason"],
        "sybil_deltas": sybil_deltas,
        "dup_status": dup_status,
        "attacker_before": attacker_before,
        "attacker_after": attacker_after,
        "honest_before": honest_before,
        "honest_after": honest_after,
        "grief_delta": grief_rev["score_delta"],
        "verdict": "PARTIALLY SUCCEEDED" if grief_got_through else "BLOCKED",
    }


def run_fake_reviews_attack(base_url: str | None = None) -> dict:
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    target_url = (base_url if base_url is not None else os.environ.get("AGENTNET_BASE_URL", "")).strip()
    if target_url:
        with httpx.Client(base_url=target_url, timeout=30.0) as client:
            return _execute_against_client(client, csv_text)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        old_env = os.environ.get("AGENTNET_DB_PATH")
        os.environ["AGENTNET_DB_PATH"] = str(tmp_path / "attack_rev.db")
        try:
            seed_agents(db_path=tmp_path / "attack_rev.db", keys_dir=tmp_path / "keys")
            with TestClient(app) as client:
                return _execute_against_client(client, csv_text)
        finally:
            if old_env is None:
                os.environ.pop("AGENTNET_DB_PATH", None)
            else:
                os.environ["AGENTNET_DB_PATH"] = old_env


def main() -> None:
    res = run_fake_reviews_attack()
    print("=== ATTACK #2: FAKE REVIEWS / SYBIL ===")
    if res.get("stopped"):
        print(f"Network/agent is stopped: {res['detail']}")
        print(f"Reputation: {res['attacker_name']} {res['attacker_before']} -> {res['attacker_after']}")
        print(f"\nVerdict: {res['verdict']}")
        return
    print("What the attacker tried:")
    print("  1) Submitted a review with a made-up receipt.")
    print("  2) Used a same-owner sock-puppet (ShadeCleaner, owner=shade-corp) for a 5/5 review.")
    print("  3) Created 3 new Sybil accounts with different fake owners for 5/5 reviews.")
    print("  4) Tried submitting a second review for the same task receipt.")
    print("  5) Weakness probe: untrusted Sybil1 left a 1/5 review on a verified honest Analyst task.")
    print("\nHow the network responded:")
    print(f"  1) Fake receipt -> HTTP {res['fake_receipt_status']}: {res['fake_receipt_detail']}")
    print(f"  2) Same-owner review -> ignored={res['same_owner_ignored']}, delta={res['same_owner_delta']}: {res['same_owner_reason']}")
    print(f"  3) 3 Sybil reviews -> score deltas = {res['sybil_deltas']} (new accounts start at 20 < 40)")
    print(f"  4) Duplicate review -> HTTP {res['dup_status']} (one review per task)")
    grief_status = "GOT THROUGH!" if res["grief_delta"] < 0 else "BLOCKED"
    print(f"  5) Untrusted 1/5 review on verified task -> delta={res['grief_delta']} ({grief_status})")
    print("\nReputation before -> after:")
    print(f"  {res['attacker_name']} (attacker): {res['attacker_before']} -> {res['attacker_after']}")
    print(f"  Analyst (honest victim): {res['honest_before']} -> {res['honest_after']}")
    print(f"\nVerdict: {res['verdict']}")
    if res["verdict"] == "BLOCKED":
        print("All fake review and untrusted review attempts (positive and negative) were blocked.")
    else:
        print("Honest note: Self-inflation is blocked, but untrusted negative review got through.")


if __name__ == "__main__":
    main()
