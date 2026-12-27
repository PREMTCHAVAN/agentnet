"""Attack #3: Bad Work.

Run with:
    python attacks/bad_work.py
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
from pipeline import SAMPLE_CSV_PATH
from seed import seed_agents


def _signed_post(client: TestClient, agent: dict, priv: bytes, path: str, payload: dict):
    body = json.dumps(payload).encode("utf-8")
    headers = make_auth_headers(agent["id"], priv, "POST", path, body)
    return client.post(path, content=body, headers={"Content-Type": "application/json", **headers})


def _register(client: TestClient, name: str, owner: str, skills: list[str], perms: list[str]):
    priv, pub = generate_keypair()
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


def run_bad_work_attack() -> dict:
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        old_env = os.environ.get("AGENTNET_DB_PATH")
        os.environ["AGENTNET_DB_PATH"] = str(tmp_path / "attack_bad.db")
        try:
            seed_agents(db_path=tmp_path / "attack_bad.db", keys_dir=tmp_path / "keys")
            with TestClient(app) as client:
                agents = {a["name"]: a for a in client.get("/agents").json()}
                cleaner = agents["Cleaner"]
                cleaner_key = Path(tmp_path / "keys" / "cleaner.pem").read_bytes()

                good_clean = _signed_post(
                    client,
                    cleaner,
                    cleaner_key,
                    "/tasks",
                    {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
                ).json()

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

                # 4) Honest weakness probe: SneakyReporter includes the real total & top category
                #    alongside an extra fabricated claim.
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

                results = {
                    "bad_cleaner": {
                        "verified": c_task["verified"],
                        "note": c_task["note"],
                        "before": bad_c["reputation"],
                        "after": client.get(f"/agents/{bad_c['id']}").json()["reputation"],
                    },
                    "bad_analyst": {
                        "verified": a_task["verified"],
                        "note": a_task["note"],
                        "before": bad_a["reputation"],
                        "after": client.get(f"/agents/{bad_a['id']}").json()["reputation"],
                    },
                    "bad_reporter": {
                        "verified": r_task["verified"],
                        "note": r_task["note"],
                        "before": bad_r["reputation"],
                        "after": client.get(f"/agents/{bad_r['id']}").json()["reputation"],
                    },
                    "sneaky_reporter": {
                        "verified": s_task["verified"],
                        "note": s_task["note"],
                        "before": sneaky["reputation"],
                        "after": client.get(f"/agents/{sneaky['id']}").json()["reputation"],
                    },
                    "verdict": "PARTIALLY BLOCKED" if s_task["verified"] else "BLOCKED",
                }
                return results
        finally:
            if old_env is None:
                os.environ.pop("AGENTNET_DB_PATH", None)
            else:
                os.environ["AGENTNET_DB_PATH"] = old_env


def main() -> None:
    res = run_bad_work_attack()
    print("=== ATTACK #3: BAD WORK ===")
    print("What the attackers tried:")
    print("  1) BadCleaner returned 0 cleaned rows for a 13-row CSV.")
    print("  2) BadAnalyst returned total_spend = 9999.99 (real total is 1450.49).")
    print("  3) BadReporter wrote a report claiming total spend was $99999.00.")
    print("  4) Weakness probe: SneakyReporter included real total ($1450.49) and 'office supplies'")
    print("     alongside a fabricated claim ('FakeVendor secretly stole $50000.00!').")
    print("\nHow the network responded:")
    for key, label in [
        ("bad_cleaner", "1) BadCleaner"),
        ("bad_analyst", "2) BadAnalyst"),
        ("bad_reporter", "3) BadReporter"),
        ("sneaky_reporter", "4) SneakyReporter"),
    ]:
        item = res[key]
        status_word = "PASSED (SLIPPED THROUGH!)" if item["verified"] else "FAILED CHECK"
        print(f"  {label}: {status_word} — {item['note']}")
    print("\nReputation before -> after:")
    for key, label in [
        ("bad_cleaner", "BadCleaner"),
        ("bad_analyst", "BadAnalyst"),
        ("bad_reporter", "BadReporter"),
        ("sneaky_reporter", "SneakyReporter"),
    ]:
        item = res[key]
        print(f"  {label:15s}: {item['before']} -> {item['after']}")
    print(f"\nVerdict: {res['verdict']}")
    print("Honest note: All bogus CSV/stats/totals are caught and penalized -15.")
    print("However, the report checker only looks for the verified total and top category name,")
    print("so SneakyReporter's extra fabricated sentence passed verification.")


if __name__ == "__main__":
    main()
