"""Tests for Step 4: independent checker, reputation rules, receipts, and reviews."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import db
from app.crypto import generate_keypair, make_auth_headers
from app.main import app
from pipeline import SAMPLE_CSV_PATH
from seed import seed_agents


@pytest.fixture()
def env(tmp_path, monkeypatch):
    test_db = tmp_path / "test_rep.db"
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


def test_new_agents_start_at_20_and_bad_work_penalizes_15(env):
    client, _, _ = env
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    bad_cleaner, bad_priv = _register(
        client, "SloppyCleaner", "owner-bad", ["clean_csv"], ["read_raw_data"]
    )
    assert bad_cleaner["reputation"] == 20

    # Bad agent submits bogus cleaned output claiming 0 rows.
    resp = _signed_post(
        client,
        bad_cleaner,
        bad_priv,
        "/tasks",
        {
            "receiver_id": bad_cleaner["id"],
            "stage": "clean",
            "payload": {"csv_text": csv_text},
            "submitted_output": {
                "cleaned_rows": [],
                "summary": {"input_rows": 13, "kept_rows": 0, "dropped_rows": 13},
            },
        },
    )
    assert resp.status_code == 201
    task = resp.json()
    assert task["verified"] is False
    assert task["status"] == "failed_verification"
    assert task["receipt_id"] is None

    updated = client.get(f"/agents/{bad_cleaner['id']}").json()
    assert updated["reputation"] == 5  # 20 - 15

    events = client.get("/reputation-events").json()
    assert events[0]["agent_name"] == "SloppyCleaner"
    assert events[0]["delta"] == -15
    assert "FAILED verification" in events[0]["reason"]


def test_bad_analyze_and_bad_report_caught_against_original_csv(env):
    client, _, keys_dir = env
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    clean_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()

    # Bad Analyst submits inflated total spend.
    bad_analyst, bad_a_priv = _register(
        client, "BadAnalyst", "owner-a", ["compute_stats"], ["read_clean_data"]
    )
    analyze_resp = _signed_post(
        client,
        bad_analyst,
        bad_a_priv,
        "/tasks",
        {
            "receiver_id": bad_analyst["id"],
            "parent_task_id": clean_task["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": clean_task["output_data"]["cleaned_rows"]},
            "submitted_output": {"row_count": 6, "total_spend": 9999.99, "average_expense": 1666.66},
        },
    )
    assert analyze_resp.json()["verified"] is False
    assert client.get(f"/agents/{bad_analyst['id']}").json()["reputation"] == 5

    # Bad Reporter submits report text with a made-up total.
    bad_reporter, bad_r_priv = _register(
        client, "BadReporter", "owner-r", ["write_summary"], ["read_analysis"]
    )
    report_resp = _signed_post(
        client,
        bad_reporter,
        bad_r_priv,
        "/tasks",
        {
            "receiver_id": bad_reporter["id"],
            "parent_task_id": clean_task["id"],
            "stage": "report",
            "payload": {},
            "submitted_output": {"report_text": "Everything looks great! Total spend was $99999.00 on office supplies."},
        },
    )
    assert report_resp.json()["verified"] is False
    assert client.get(f"/agents/{bad_reporter['id']}").json()["reputation"] == 5


def test_cannot_frame_another_agent_with_submitted_output(env):
    client, _, keys_dir = env
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    analyst = agents["Analyst"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    resp = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {
            "receiver_id": analyst["id"],
            "stage": "clean",
            "payload": {"csv_text": csv_text},
            "submitted_output": {"cleaned_rows": []},
        },
    )
    assert resp.status_code == 403
    assert client.get(f"/agents/{analyst['id']}").json()["reputation"] == 50


def test_reviews_require_verified_receipt_and_allow_only_one_per_task(env):
    client, _, keys_dir = env
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    analyst = agents["Analyst"]
    reporter = agents["Reporter"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()
    reporter_key = Path(keys_dir, "reporter.pem").read_bytes()

    # Fake receipt rejected.
    bad_rev = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/reviews",
        {"receipt_id": "fake-receipt", "rating": 5, "comment": "Great!"},
    )
    assert bad_rev.status_code == 403

    clean_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()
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
    ).json()
    receipt = analyze_task["receipt_id"]

    # Third party (Reporter) cannot review Cleaner -> Analyst's task.
    wrong_reviewer = _signed_post(
        client,
        reporter,
        reporter_key,
        "/reviews",
        {"receipt_id": receipt, "rating": 5, "comment": "Not my task"},
    )
    assert wrong_reviewer.status_code == 403

    # First valid review succeeds (same pair already gained +5 on task, so review shrinks to +2).
    first = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/reviews",
        {"receipt_id": receipt, "rating": 5, "comment": "Spot on!"},
    )
    assert first.status_code == 201
    assert first.json()["ignored"] is False
    assert first.json()["score_delta"] == 2
    assert client.get(f"/agents/{analyst['id']}").json()["reputation"] == 57  # 50 + 5 + 2

    # Duplicate review for same task rejected (409).
    dup = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/reviews",
        {"receipt_id": receipt, "rating": 5, "comment": "Again!"},
    )
    assert dup.status_code == 409


def test_same_owner_review_is_ignored(env):
    client, _, keys_dir = env
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    # Same-owner helper agent owned by team-data.
    sock_analyst, _ = _register(
        client, "SockAnalyst", "team-data", ["compute_stats"], ["read_clean_data"]
    )
    clean_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()
    task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {
            "receiver_id": sock_analyst["id"],
            "parent_task_id": clean_task["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": clean_task["output_data"]["cleaned_rows"]},
        },
    ).json()

    # Task passed, but same-owner gain is ignored.
    assert task["verified"] is True
    assert client.get(f"/agents/{sock_analyst['id']}").json()["reputation"] == 20

    # Same-owner review is ignored too.
    rev = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/reviews",
        {"receipt_id": task["receipt_id"], "rating": 5, "comment": "Self hype"},
    )
    assert rev.status_code == 201
    assert rev.json()["ignored"] is True
    assert rev.json()["score_delta"] == 0
    assert "Same-owner" in rev.json()["reason"]
    assert client.get(f"/agents/{sock_analyst['id']}").json()["reputation"] == 20


def test_untrusted_requester_cannot_boost_reputation_and_repeated_pairs_shrink(env):
    client, _, keys_dir = env
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    analyst = agents["Analyst"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    # Untrusted new requester (rep=20 < 40) cannot boost a target even with a verified task.
    sybil, sybil_priv = _register(client, "Sybil1", "sybil-owner-1", ["clean_csv"], ["read_raw_data"])
    target, _ = _register(client, "Target", "target-owner", ["compute_stats"], ["read_clean_data"])

    s_clean = _signed_post(
        client,
        sybil,
        sybil_priv,
        "/tasks",
        {"receiver_id": sybil["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()
    s_task = _signed_post(
        client,
        sybil,
        sybil_priv,
        "/tasks",
        {
            "receiver_id": target["id"],
            "parent_task_id": s_clean["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": s_clean["output_data"]["cleaned_rows"]},
        },
    ).json()
    assert s_task["verified"] is True
    assert client.get(f"/agents/{target['id']}").json()["reputation"] == 20  # +0 (untrusted requester)

    s_rev = _signed_post(
        client,
        sybil,
        sybil_priv,
        "/reviews",
        {"receipt_id": s_task["receipt_id"], "rating": 5, "comment": "Fake hype"},
    ).json()
    assert s_rev["score_delta"] == 0
    assert "not yet trusted" in s_rev["reason"]
    assert client.get(f"/agents/{target['id']}").json()["reputation"] == 20

    # Trusted repeated pair (Cleaner -> Analyst) shrinks: +5, +2, +1, +0.
    clean_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()
    deltas = []
    for _ in range(4):
        _signed_post(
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
        latest = [e for e in client.get("/reputation-events").json() if e["agent_id"] == analyst["id"]][0]
        deltas.append(latest["delta"])

    assert deltas == [5, 2, 1, 0]
    assert client.get(f"/agents/{analyst['id']}").json()["reputation"] == 58
