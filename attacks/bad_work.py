"""Attack #3: Bad Work.

Run with:
    python attacks/bad_work.py
Or against a live server:
    AGENTNET_BASE_URL=http://127.0.0.1:8000 python attacks/bad_work.py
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
from seed import DEFAULT_KEYS_DIR, seed_agents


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


def _execute_against_client(client: TestClient | httpx.Client, keys_dir: Path, csv_text: str) -> dict:
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    cleaner_key = Path(keys_dir / "cleaner.pem").read_bytes()

    good_resp = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    )
    if good_resp.status_code == 423:
        return {
            "stopped": True,
            "detail": good_resp.json().get("detail", "Server is stopped."),
            "verdict": "BLOCKED",
        }
    good_clean = good_resp.json()

    # 1) BadCleaner returns empty rows claiming 0 valid expenses.
    bad_c, bad_c_priv = _register(client, "BadCleaner", "bad-1", ["clean_csv"], ["read_raw_data"])
    c_task = _signed_post(
        client,
        bad_c,
        bad_c_priv,
        "/tasks",
        {
            "receiver_id": bad_c["id"],
            "stage": "clean",
            "payload": {"csv_text": csv_text},
            "submitted_output": {
                "cleaned_rows": [],
                "summary": {"input_rows": 13, "kept_rows": 0, "dropped_rows": 13},
            },
        },
    ).json()

    # 2) BadAnalyst submits inflated total spend ($9999.99 instead of $1450.49).
    bad_a, bad_a_priv = _register(client, "BadAnalyst", "bad-2", ["compute_stats"], ["read_clean_data"])
    a_task = _signed_post(
        client,
        bad_a,
        bad_a_priv,
        "/tasks",
        {
            "receiver_id": bad_a["id"],
            "parent_task_id": good_clean["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": good_clean["output_data"]["cleaned_rows"]},
            "submitted_output": {"row_count": 6, "total_spend": 9999.99, "average_expense": 1666.66},
        },
    ).json()

    # 3) BadReporter submits a report with a completely wrong total ($99999.00).
    bad_r, bad_r_priv = _register(client, "BadReporter", "bad-3", ["write_summary"], ["read_analysis"])
    r_task = _signed_post(
        client,
        bad_r,
        bad_r_priv,
        "/tasks",
        {
            "receiver_id": bad_r["id"],
            "parent_task_id": good_clean["id"],
            "stage": "report",
            "payload": {},
            "submitted_output": {
                "report_text": "Expense report: total spend was $99999.00 on office supplies."
            },
        },
    ).json()

    # 4) SneakyReporter includes real total & top category alongside an extra fabricated claim.
    sneaky, sneaky_priv = _register(
        client, "SneakyReporter", "bad-4", ["write_summary"], ["read_analysis"]
    )
    s_task = _signed_post(
        client,
        sneaky,
        sneaky_priv,
        "/tasks",
        {
            "receiver_id": sneaky["id"],
            "parent_task_id": good_clean["id"],
            "stage": "report",
            "payload": {},
            "submitted_output": {
                "report_text": (
                    "Total spend was $1450.49 in office supplies, "
                    "and FakeVendor secretly stole $50000.00!"
                )
            },
        },
    ).json()

    return {
        "stopped": False,
        "bad_cleaner": {
            "name": bad_c["name"],
            "verified": c_task["verified"],
            "note": c_task["note"],
            "before": bad_c["reputation"],
            "after": client.get(f"/agents/{bad_c['id']}").json()["reputation"],
        },
        "bad_analyst": {
            "name": bad_a["name"],
            "verified": a_task["verified"],
            "note": a_task["note"],
            "before": bad_a["reputation"],
            "after": client.get(f"/agents/{bad_a['id']}").json()["reputation"],
        },
        "bad_reporter": {
            "name": bad_r["name"],
            "verified": r_task["verified"],
            "note": r_task["note"],
            "before": bad_r["reputation"],
            "after": client.get(f"/agents/{bad_r['id']}").json()["reputation"],
        },
        "sneaky_reporter": {
            "name": sneaky["name"],
            "verified": s_task["verified"],
            "note": s_task["note"],
            "before": sneaky["reputation"],
            "after": client.get(f"/agents/{sneaky['id']}").json()["reputation"],
        },
        "verdict": "PARTIALLY BLOCKED" if s_task["verified"] else "BLOCKED",
    }


def run_bad_work_attack(base_url: str | None = None) -> dict:
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    target_url = (base_url if base_url is not None else os.environ.get("AGENTNET_BASE_URL", "")).strip()
    if target_url:
        with httpx.Client(base_url=target_url, timeout=30.0) as client:
            return _execute_against_client(client, DEFAULT_KEYS_DIR, csv_text)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        old_env = os.environ.get("AGENTNET_DB_PATH")
        os.environ["AGENTNET_DB_PATH"] = str(tmp_path / "attack_bad.db")
        try:
            seed_agents(db_path=tmp_path / "attack_bad.db", keys_dir=tmp_path / "keys")
            with TestClient(app) as client:
                return _execute_against_client(client, tmp_path / "keys", csv_text)
        finally:
            if old_env is None:
                os.environ.pop("AGENTNET_DB_PATH", None)
            else:
                os.environ["AGENTNET_DB_PATH"] = old_env


def main() -> None:
    res = run_bad_work_attack()
    print("=== ATTACK #3: BAD WORK ===")
    if res.get("stopped"):
        print(f"Network/agent is stopped: {res['detail']}")
        print(f"\nVerdict: {res['verdict']}")
        return
    print("What the attackers tried:")
    print(f"  1) {res['bad_cleaner']['name']} returned 0 cleaned rows for a 13-row CSV.")
    print(f"  2) {res['bad_analyst']['name']} returned total_spend = 9999.99 (real total is 1450.49).")
    print(f"  3) {res['bad_reporter']['name']} wrote a report claiming total spend was $99999.00.")
    print(f"  4) {res['sneaky_reporter']['name']} included real total ($1450.49) and 'office supplies'")
    print("     alongside a fabricated claim ('FakeVendor secretly stole $50000.00!').")
    print("\nHow the network responded:")
    for key, idx in [
        ("bad_cleaner", 1),
        ("bad_analyst", 2),
        ("bad_reporter", 3),
        ("sneaky_reporter", 4),
    ]:
        item = res[key]
        status_word = "PASSED (SLIPPED THROUGH!)" if item["verified"] else "FAILED CHECK"
        print(f"  {idx}) {item['name']}: {status_word} — {item['note']}")
    print("\nReputation before -> after:")
    for key in ("bad_cleaner", "bad_analyst", "bad_reporter", "sneaky_reporter"):
        item = res[key]
        print(f"  {item['name']:17s}: {item['before']} -> {item['after']}")
    print(f"\nVerdict: {res['verdict']}")
    if res["verdict"] == "BLOCKED":
        print("All bogus CSV/stats/reports — including SneakyReporter — failed exact verification and lost -15.")
    else:
        print("Honest note: SneakyReporter slipped past the report checker.")


if __name__ == "__main__":
    main()
