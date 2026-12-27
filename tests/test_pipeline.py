"""Tests for Step 3: discovery, cleaning rules, analysis, LLM fallback, and 3-agent pipeline."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import db, workers
from app.crypto import generate_keypair, make_auth_headers
from app.main import app
from pipeline import SAMPLE_CSV_PATH, run_pipeline
from seed import seed_agents


@pytest.fixture()
def seeded_env(tmp_path, monkeypatch):
    test_db = tmp_path / "test_pipeline.db"
    keys_dir = tmp_path / "keys"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    seed_agents(db_path=test_db, keys_dir=keys_dir)
    with TestClient(app) as client:
        yield client, test_db, keys_dir


def _signed_post(client: TestClient, agent: dict, private_pem: bytes, path: str, payload: dict):
    body = json.dumps(payload).encode("utf-8")
    headers = make_auth_headers(agent["id"], private_pem, "POST", path, body)
    return client.post(path, content=body, headers={"Content-Type": "application/json", **headers})


def test_clean_expenses_applies_all_rules_on_sample_csv():
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    result = workers.clean_expenses(csv_text)

    assert result["summary"] == {"input_rows": 13, "kept_rows": 6, "dropped_rows": 7}
    assert len(result["rules_applied"]) == 5

    reasons = [row["reason"] for row in result["dropped_rows"]]
    assert reasons.count("duplicate_row") == 2
    assert reasons.count("invalid_or_missing_date") == 2
    assert reasons.count("invalid_or_nonpositive_amount") == 3

    categories = {row["category"] for row in result["cleaned_rows"]}
    assert "uncategorized" in categories
    assert all(row["amount"] > 0 for row in result["cleaned_rows"])


def test_analyze_expenses_exact_totals():
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    cleaned = workers.clean_expenses(csv_text)["cleaned_rows"]
    analysis = workers.analyze_expenses(cleaned)

    assert analysis["row_count"] == 6
    assert analysis["total_spend"] == 1450.49
    assert analysis["average_expense"] == 241.75
    assert analysis["top_category"] == {"name": "office supplies", "total": 1250.0}
    assert analysis["spend_by_category"]["food"] == 75.25
    assert analysis["spend_by_category"]["software"] == 89.99
    assert analysis["spend_by_category"]["travel"] == 12.5


def test_generate_report_fallback_without_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    analysis = workers.analyze_expenses(
        workers.clean_expenses(SAMPLE_CSV_PATH.read_text(encoding="utf-8"))["cleaned_rows"]
    )
    report = workers.generate_report(analysis, {"input_rows": 13, "kept_rows": 6, "dropped_rows": 7})

    assert report["generator"] == "template"
    assert report["commentary"] is None
    assert report["commentary_status"] == "none"
    assert report["fallback_reason"] == "GEMINI_API_KEY not set"
    assert "$1450.49" in report["report_text"]
    assert "office supplies" in report["report_text"]


def test_generate_report_uses_llm_when_key_set(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-test-key")
    monkeypatch.setattr(workers, "_call_gemini", lambda key, a, s: "Mocked LLM summary.")
    analysis = workers.analyze_expenses(
        workers.clean_expenses(SAMPLE_CSV_PATH.read_text(encoding="utf-8"))["cleaned_rows"]
    )
    report = workers.generate_report(analysis)

    assert report["generator"] == "template+llm_commentary"
    assert report["commentary"] == "Mocked LLM summary."
    assert report["commentary_status"] == "unverified"
    assert "$1450.49" in report["report_text"]


def test_generate_report_falls_back_if_llm_fails(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-test-key")

    def boom(key, a, s):
        raise TimeoutError("network timeout")

    monkeypatch.setattr(workers, "_call_gemini", boom)
    analysis = workers.analyze_expenses(
        workers.clean_expenses(SAMPLE_CSV_PATH.read_text(encoding="utf-8"))["cleaned_rows"]
    )
    report = workers.generate_report(analysis)

    assert report["generator"] == "template"
    assert report["commentary"] is None
    assert report["commentary_status"] == "none"
    assert "TimeoutError" in report["fallback_reason"]
    assert "$1450.49" in report["report_text"]


def test_discover_picks_highest_reputation_matching_skill_and_permission(seeded_env):
    client, test_db, keys_dir = seeded_env
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    # Add a stronger Analyst and an Analyst missing the required permission.
    _, pub_strong = generate_keypair()
    strong_analyst = client.post(
        "/agents",
        json={
            "name": "AnalystPro",
            "owner": "team-pro",
            "skills": ["compute_stats"],
            "permissions": ["read_clean_data"],
            "public_key": pub_strong,
        },
    ).json()
    db.adjust_reputation(strong_analyst["id"], 55, db_path=test_db)  # 20 -> 75

    _, pub_noperm = generate_keypair()
    no_perm_analyst = client.post(
        "/agents",
        json={
            "name": "AnalystNoPerm",
            "owner": "team-other",
            "skills": ["compute_stats"],
            "permissions": [],
            "public_key": pub_noperm,
        },
    ).json()
    db.adjust_reputation(no_perm_analyst["id"], 75, db_path=test_db)  # 20 -> 95 (still excluded!)

    resp = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/discover",
        {"required_skill": "compute_stats", "required_permission": "read_clean_data"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["selected"]["name"] == "AnalystPro"
    assert data["candidates_considered"] == 2  # Analyst and AnalystPro; AnalystNoPerm excluded


def test_discover_and_tasks_require_signature_and_matching_permissions(seeded_env):
    client, _, keys_dir = seeded_env
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    reporter = agents["Reporter"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    # Unsigned calls must fail with 401.
    assert client.post("/discover", json={"required_skill": "compute_stats"}).status_code == 401
    assert (
        client.post("/tasks", json={"receiver_id": reporter["id"], "stage": "analyze", "payload": {}}).status_code
        == 401
    )

    # Signed call sending 'analyze' to Reporter (who lacks compute_stats) must fail with 403.
    resp = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": reporter["id"], "stage": "analyze", "payload": {"cleaned_rows": []}},
    )
    assert resp.status_code == 403


def test_end_to_end_three_agent_signed_pipeline(seeded_env):
    client, _, keys_dir = seeded_env
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")

    result = run_pipeline(client, csv_text, keys_dir=keys_dir)

    assert result["clean_task"]["status"] == "verified"
    assert result["clean_task"]["verified"] is True
    assert result["clean_task"]["receipt_id"] is not None
    assert result["clean_task"]["output_data"]["summary"]["kept_rows"] == 6
    assert result["analyst_discovery"]["selected"]["name"] == "Analyst"
    assert result["analyze_task"]["status"] == "verified"
    assert result["analyze_task"]["verified"] is True
    assert result["analyze_task"]["output_data"]["total_spend"] == 1450.49
    assert result["reporter_discovery"]["selected"]["name"] == "Reporter"
    assert result["report_task"]["status"] == "verified"
    assert result["report_task"]["verified"] is True
    assert result["report_task"]["output_data"]["generator"] == "template"
    assert "$1450.49" in result["report_task"]["output_data"]["report_text"]

    # Check reputation after verified pipeline:
    # Cleaner self-task is ignored (+0 -> 50); Analyst gets +5 (-> 55); Reporter gets +5 (-> 55).
    updated = {a["name"]: a["reputation"] for a in client.get("/agents").json()}
    assert updated["Cleaner"] == 50
    assert updated["Analyst"] == 55
    assert updated["Reporter"] == 55

    # Confirm all 3 tasks are saved in SQLite and visible in /tasks.
    saved_tasks = client.get("/tasks").json()
    assert [t["stage"] for t in saved_tasks] == ["clean", "analyze", "report"]

    # Confirm discovery and task handoffs are logged for humans in /audit.
    outcomes = [log["action"] for log in client.get("/audit").json()]
    assert outcomes.count("POST /discover") == 2
    assert outcomes.count("POST /tasks") == 3
