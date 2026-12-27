"""Run the 3-agent expense pipeline using real Ed25519-signed requests.

Flow:
1. Cleaner cleans the messy CSV via signed POST /tasks (stage='clean').
2. Cleaner discovers the best Analyst via signed POST /discover
   (skill='compute_stats', permission='read_clean_data', highest reputation).
3. Cleaner sends the cleaned rows to Analyst via signed POST /tasks (stage='analyze').
4. Analyst discovers the best Reporter via signed POST /discover
   (skill='write_summary', permission='read_analysis', highest reputation).
5. Analyst sends the analysis to Reporter via signed POST /tasks (stage='report').
6. Reporter returns a short report (LLM if GEMINI_API_KEY is set, else fallback).
"""

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.crypto import make_auth_headers
from app.main import app
from seed import DEFAULT_KEYS_DIR, seed_agents

SAMPLE_CSV_PATH = Path(__file__).resolve().parent / "data" / "sample_expenses.csv"


def _signed_post(
    client: TestClient,
    agent: dict[str, Any],
    private_pem: bytes,
    path: str,
    payload: dict[str, Any],
):
    body = json.dumps(payload).encode("utf-8")
    headers = make_auth_headers(agent["id"], private_pem, "POST", path, body)
    resp = client.post(
        path,
        content=body,
        headers={"Content-Type": "application/json", **headers},
    )
    resp.raise_for_status()
    return resp.json()


def _load_agent_key(agent_name: str, keys_dir: Path) -> bytes:
    key_path = keys_dir / f"{agent_name.lower()}.pem"
    if not key_path.exists():
        raise FileNotFoundError(f"Missing private key file for {agent_name}: {key_path}")
    return key_path.read_bytes()


def run_pipeline(
    client: TestClient,
    csv_text: str,
    keys_dir: str | Path = DEFAULT_KEYS_DIR,
) -> dict[str, Any]:
    """Execute Cleaner -> Analyst -> Reporter with signed discovery and handoffs."""
    target_keys_dir = Path(keys_dir)
    agents = {agent["name"]: agent for agent in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    cleaner_key = _load_agent_key(cleaner["name"], target_keys_dir)

    # Stage 1: Cleaner runs cleaning on raw CSV.
    clean_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    )

    # Stage 2: Cleaner discovers Analyst by skill, permission, and reputation.
    analyst_discovery = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/discover",
        {"required_skill": "compute_stats", "required_permission": "read_clean_data"},
    )
    analyst = analyst_discovery["selected"]
    analyze_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {
            "receiver_id": analyst["id"],
            "parent_task_id": clean_task["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": clean_task["output_data"]["cleaned_rows"]},
        },
    )

    # Stage 3: Analyst discovers Reporter by skill, permission, and reputation.
    analyst_key = _load_agent_key(analyst["name"], target_keys_dir)
    reporter_discovery = _signed_post(
        client,
        analyst,
        analyst_key,
        "/discover",
        {"required_skill": "write_summary", "required_permission": "read_analysis"},
    )
    reporter = reporter_discovery["selected"]
    report_task = _signed_post(
        client,
        analyst,
        analyst_key,
        "/tasks",
        {
            "receiver_id": reporter["id"],
            "parent_task_id": analyze_task["id"],
            "stage": "report",
            "payload": {
                "analysis": analyze_task["output_data"],
                "cleaning_summary": clean_task["output_data"]["summary"],
            },
        },
    )

    return {
        "clean_task": clean_task,
        "analyst_discovery": analyst_discovery,
        "analyze_task": analyze_task,
        "reporter_discovery": reporter_discovery,
        "report_task": report_task,
    }


if __name__ == "__main__":
    seed_agents()
    csv_data = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    with TestClient(app) as client:
        result = run_pipeline(client, csv_data)

    print("1) CLEAN:", result["clean_task"]["note"])
    print("2) DISCOVER ANALYST:", result["analyst_discovery"]["reason"])
    print("3) ANALYZE:", result["analyze_task"]["note"])
    print("4) DISCOVER REPORTER:", result["reporter_discovery"]["reason"])
    print("5) REPORT:", result["report_task"]["note"])
    print("\n--- Final Report ---")
    print(result["report_task"]["output_data"]["report_text"])
