"""Tests for Step 7: tamper-evident SHA-256 hash chain on audit_log."""

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import db
from app.crypto import make_auth_headers
from app.main import app
from seed import seed_agents


@pytest.fixture()
def env(tmp_path, monkeypatch):
    test_db = tmp_path / "test_chain.db"
    keys_dir = tmp_path / "keys"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    seed_agents(db_path=test_db, keys_dir=keys_dir)
    with TestClient(app) as client:
        yield client, test_db, keys_dir


def _signed_ping(client: TestClient, agent: dict, priv: bytes, message: str):
    body = json.dumps({"message": message}).encode("utf-8")
    headers = make_auth_headers(agent["id"], priv, "POST", "/agent/ping", body)
    return client.post("/agent/ping", content=body, headers={"Content-Type": "application/json", **headers})


def test_empty_log_verifies_intact(env):
    client, _, _ = env
    resp = client.get("/audit/verify")
    assert resp.status_code == 200
    data = resp.json()
    assert data["valid"] is True
    assert data["checked_entries"] == 0
    assert data["head_hash"] == db.GENESIS_HASH


def test_valid_chain_links_every_entry(env):
    client, _, keys_dir = env
    cleaner = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    for i in range(3):
        assert _signed_ping(client, cleaner, cleaner_key, f"msg-{i}").status_code == 200

    # /audit returns newest first, so reverse to inspect chronological chain.
    entries = list(reversed(client.get("/audit").json()))
    assert len(entries) == 3
    assert entries[0]["prev_hash"] == db.GENESIS_HASH
    assert entries[1]["prev_hash"] == entries[0]["entry_hash"]
    assert entries[2]["prev_hash"] == entries[1]["entry_hash"]

    verify = client.get("/audit/verify").json()
    assert verify["valid"] is True
    assert verify["checked_entries"] == 3
    assert verify["head_hash"] == entries[2]["entry_hash"]


def test_editing_entry_is_detected(env):
    client, test_db, keys_dir = env
    cleaner = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    for i in range(3):
        assert _signed_ping(client, cleaner, cleaner_key, f"msg-{i}").status_code == 200

    entries = list(reversed(client.get("/audit").json()))
    middle_id = entries[1]["id"]

    # Attacker edits the middle audit log entry directly in SQLite.
    with sqlite3.connect(test_db) as conn:
        conn.execute("UPDATE audit_log SET reason = 'Forged clean record' WHERE id = ?", (middle_id,))
        conn.commit()
    conn.close()

    verify = client.get("/audit/verify").json()
    assert verify["valid"] is False
    assert verify["broken_at_id"] == middle_id
    assert "hash mismatch" in verify["reason"]


def test_deleting_entry_breaks_chain_and_is_detected(env):
    client, test_db, keys_dir = env
    cleaner = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    for i in range(3):
        assert _signed_ping(client, cleaner, cleaner_key, f"msg-{i}").status_code == 200

    entries = list(reversed(client.get("/audit").json()))
    middle_id = entries[1]["id"]
    next_id = entries[2]["id"]

    with sqlite3.connect(test_db) as conn:
        conn.execute("DELETE FROM audit_log WHERE id = ?", (middle_id,))
        conn.commit()
    conn.close()

    verify = client.get("/audit/verify").json()
    assert verify["valid"] is False
    assert verify["broken_at_id"] == next_id
    assert "prev_hash mismatch" in verify["reason"]


def test_dashboard_includes_verify_log_button(env):
    client, _, _ = env
    html = client.get("/").text
    assert "Verify Log" in html
    assert "/audit/verify" in html
