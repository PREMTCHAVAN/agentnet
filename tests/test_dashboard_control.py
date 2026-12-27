"""Tests for Step 6: dashboard, admin token auth, and hard stop controls (incl. mid-task)."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import db
from app.crypto import generate_keypair, make_auth_headers
from app.main import app
from pipeline import SAMPLE_CSV_PATH
from seed import seed_agents

TEST_ADMIN_TOKEN = "test-admin-secret-token"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    test_db = tmp_path / "test_dash.db"
    keys_dir = tmp_path / "keys"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    monkeypatch.setenv("AGENTNET_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    seed_agents(db_path=test_db, keys_dir=keys_dir)
    with TestClient(app) as client:
        yield client, test_db, keys_dir


def _signed_post(client: TestClient, agent: dict, priv: bytes, path: str, payload: dict):
    body = json.dumps(payload).encode("utf-8")
    headers = make_auth_headers(agent["id"], priv, "POST", path, body)
    return client.post(path, content=body, headers={"Content-Type": "application/json", **headers})


def test_dashboard_served_and_uses_safe_dom_rendering(env):
    client, _, _ = env
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    html = resp.text
    assert "AgentNet Dashboard" in html
    assert "Stop All" in html
    # All dynamic text is inserted with textContent (no raw template interpolation into innerHTML).
    assert "textContent" in html
    assert "innerHTML =" not in html.replace('innerHTML = ""', "")


def test_admin_endpoints_fail_closed_without_or_with_wrong_token(env, monkeypatch):
    client, _, _ = env
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]

    # Missing/wrong token rejected with 403.
    assert client.post(f"/admin/agents/{cleaner['id']}/stop").status_code == 403
    assert (
        client.post(
            f"/admin/agents/{cleaner['id']}/stop",
            headers={"X-Admin-Token": "wrong-token"},
        ).status_code
        == 403
    )
    assert client.post("/admin/stop-all", headers={"X-Admin-Token": "wrong"}).status_code == 403

    # Unconfigured env var fails closed with 503.
    monkeypatch.delenv("AGENTNET_ADMIN_TOKEN", raising=False)
    assert (
        client.post("/admin/stop-all", headers={"X-Admin-Token": TEST_ADMIN_TOKEN}).status_code
        == 503
    )


def test_stopped_agent_cannot_do_anything_and_is_excluded_from_discovery(env):
    client, _, keys_dir = env
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    analyst = agents["Analyst"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()
    analyst_key = Path(keys_dir, "analyst.pem").read_bytes()
    admin_headers = {"X-Admin-Token": TEST_ADMIN_TOKEN}

    # Stop Analyst.
    stop_resp = client.post(f"/admin/agents/{analyst['id']}/stop", headers=admin_headers)
    assert stop_resp.status_code == 200
    assert stop_resp.json()["stopped"] is True

    # Analyst cannot ping, discover, or submit tasks.
    assert _signed_post(client, analyst, analyst_key, "/agent/ping", {"message": "hi"}).status_code == 423
    assert _signed_post(client, analyst, analyst_key, "/discover", {"required_skill": "write_summary"}).status_code == 423
    assert _signed_post(
        client, analyst, analyst_key, "/tasks", {"receiver_id": analyst["id"], "stage": "analyze", "payload": {}}
    ).status_code == 423

    # Discovery skips stopped Analyst.
    disc = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/discover",
        {"required_skill": "compute_stats", "required_permission": "read_clean_data"},
    )
    assert disc.status_code == 404

    # Cleaner cannot send a task to stopped Analyst.
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    clean_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()
    send_to_stopped = _signed_post(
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
    assert send_to_stopped.status_code == 423

    # Resume Analyst restores access.
    assert client.post(f"/admin/agents/{analyst['id']}/resume", headers=admin_headers).status_code == 200
    assert _signed_post(client, analyst, analyst_key, "/agent/ping", {"message": "back"}).status_code == 200


def test_global_stop_blocks_all_agents(env):
    client, _, keys_dir = env
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()
    admin_headers = {"X-Admin-Token": TEST_ADMIN_TOKEN}

    assert client.post("/admin/stop-all", headers=admin_headers).status_code == 200
    assert client.get("/status").json()["global_stopped"] is True
    assert _signed_post(client, cleaner, cleaner_key, "/agent/ping", {"message": "x"}).status_code == 423

    assert client.post("/admin/resume-all", headers=admin_headers).status_code == 200
    assert _signed_post(client, cleaner, cleaner_key, "/agent/ping", {"message": "ok"}).status_code == 200


def test_stop_mid_task_aborts_before_completion_or_reputation(env, monkeypatch):
    from app import main as main_module

    client, test_db, keys_dir = env
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    analyst = agents["Analyst"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")

    clean_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()

    real_run_stage = main_module.run_stage

    def stop_during_work(stage, payload):
        out = real_run_stage(stage, payload)
        # Simulate a human hitting Stop while the worker is mid-task.
        db.set_agent_stopped(analyst["id"], True, db_path=test_db)
        return out

    monkeypatch.setattr(main_module, "run_stage", stop_during_work)

    resp = _signed_post(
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
    assert resp.status_code == 423
    assert "mid-task" in resp.json()["detail"]

    # Analyst got NO reputation gain and task is recorded as stopped_mid_task.
    assert client.get(f"/agents/{analyst['id']}").json()["reputation"] == 50
    latest_task = client.get("/tasks").json()[-1]
    assert latest_task["status"] == "stopped_mid_task"
    assert latest_task["verified"] is False


def test_xss_agent_text_stored_plain_and_dashboard_timeline_populated(env):
    client, _, keys_dir = env
    priv, pub = generate_keypair()
    evil_name = "<script>alert(1)</script>"
    evil = client.post(
        "/agents",
        json={
            "name": evil_name,
            "owner": "<img src=x onerror=alert(2)>",
            "skills": ["<b>clean</b>"],
            "permissions": ["read_raw_data"],
            "public_key": pub,
        },
    ).json()
    assert evil["name"] == evil_name

    _signed_post(client, evil, priv, "/agent/ping", {"message": "<svg onload=alert(3)>"})
    timeline = client.get("/timeline").json()
    assert any(item["actor"] == evil_name for item in timeline)
    # Dashboard HTML itself never embeds untrusted DB rows server-side.
    assert "<script>alert(1)</script>" not in client.get("/").text
