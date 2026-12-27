"""Tests for Step 2: signed requests, replay protection, and impersonation."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from app import db
from app.auth import IMPERSONATION_PENALTY, MAX_TIMESTAMP_SKEW_SECONDS
from app.crypto import generate_keypair, make_auth_headers
from app.main import app


@pytest.fixture()
def env(tmp_path, monkeypatch):
    test_db = tmp_path / "test_auth.db"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    db.init_db(test_db)

    priv_a, pub_a = generate_keypair()
    priv_b, pub_b = generate_keypair()

    with TestClient(app) as client:
        agent_a = client.post(
            "/agents",
            json={
                "name": "AgentA",
                "owner": "owner-a",
                "skills": ["clean_csv"],
                "permissions": ["read"],
                "public_key": pub_a,
            },
        ).json()
        agent_b = client.post(
            "/agents",
            json={
                "name": "AgentB",
                "owner": "owner-b",
                "skills": ["compute_stats"],
                "permissions": ["read"],
                "public_key": pub_b,
            },
        ).json()
        yield client, agent_a, priv_a, agent_b, priv_b


def _send_ping(client: TestClient, body: bytes, headers: dict[str, str]):
    return client.post(
        "/agent/ping",
        content=body,
        headers={"Content-Type": "application/json", **headers},
    )


def test_valid_signed_request_succeeds_and_is_logged(env):
    client, agent_a, priv_a, _, _ = env
    body = json.dumps({"message": "hello"}).encode("utf-8")
    headers = make_auth_headers(agent_a["id"], priv_a, "POST", "/agent/ping", body)

    resp = _send_ping(client, body, headers)
    assert resp.status_code == 200
    assert resp.json()["agent"] == "AgentA"
    assert resp.json()["echo"] == "hello"

    logs = client.get("/audit").json()
    assert len(logs) == 1
    assert logs[0]["actor"] == "AgentA"
    assert logs[0]["outcome"] == "accepted"


def test_missing_headers_rejected(env):
    client, _, _, _, _ = env
    resp = client.post("/agent/ping", json={"message": "no headers"})
    assert resp.status_code == 401
    assert client.get("/audit").json()[0]["outcome"] == "rejected"


def test_unknown_agent_rejected(env):
    client, _, priv_a, _, _ = env
    body = json.dumps({"message": "ghost"}).encode("utf-8")
    headers = make_auth_headers(999, priv_a, "POST", "/agent/ping", body)

    resp = _send_ping(client, body, headers)
    assert resp.status_code == 401
    assert client.get("/audit").json()[0]["outcome"] == "rejected"


def test_tampered_body_rejected_without_penalizing_agent(env):
    client, agent_a, priv_a, _, _ = env
    original_body = json.dumps({"message": "safe"}).encode("utf-8")
    tampered_body = json.dumps({"message": "hacked"}).encode("utf-8")
    headers = make_auth_headers(agent_a["id"], priv_a, "POST", "/agent/ping", original_body)

    resp = _send_ping(client, tampered_body, headers)
    assert resp.status_code == 401

    # Agent A's reputation must stay untouched (new agents start at 20).
    assert client.get(f"/agents/{agent_a['id']}").json()["reputation"] == 20
    assert client.get("/audit").json()[0]["outcome"] == "rejected"


def test_wrong_method_or_path_signature_rejected(env):
    client, agent_a, priv_a, _, _ = env
    body = json.dumps({"message": "hello"}).encode("utf-8")

    wrong_method = make_auth_headers(agent_a["id"], priv_a, "GET", "/agent/ping", body)
    assert _send_ping(client, body, wrong_method).status_code == 401

    wrong_path = make_auth_headers(agent_a["id"], priv_a, "POST", "/agent/other", body)
    assert _send_ping(client, body, wrong_path).status_code == 401

    assert client.get(f"/agents/{agent_a['id']}").json()["reputation"] == 20


def test_unregistered_key_rejected_without_penalizing_claimed_agent(env):
    client, agent_a, _, _, _ = env
    stranger_priv, _ = generate_keypair()
    body = json.dumps({"message": "spoof"}).encode("utf-8")
    headers = make_auth_headers(agent_a["id"], stranger_priv, "POST", "/agent/ping", body)

    resp = _send_ping(client, body, headers)
    assert resp.status_code == 401
    assert client.get(f"/agents/{agent_a['id']}").json()["reputation"] == 20

    log = client.get("/audit").json()[0]
    assert log["outcome"] == "rejected"
    assert log["actual_signer"] is None


def test_old_and_future_timestamps_rejected(env):
    client, agent_a, priv_a, _, _ = env
    body = json.dumps({"message": "stale"}).encode("utf-8")
    old_ts = str(int(time.time()) - MAX_TIMESTAMP_SKEW_SECONDS - 10)
    future_ts = str(int(time.time()) + MAX_TIMESTAMP_SKEW_SECONDS + 10)

    old_headers = make_auth_headers(agent_a["id"], priv_a, "POST", "/agent/ping", body, timestamp=old_ts)
    assert _send_ping(client, body, old_headers).status_code == 401

    future_headers = make_auth_headers(agent_a["id"], priv_a, "POST", "/agent/ping", body, timestamp=future_ts)
    assert _send_ping(client, body, future_headers).status_code == 401


def test_replayed_nonce_rejected(env):
    client, agent_a, priv_a, _, _ = env
    body = json.dumps({"message": "once"}).encode("utf-8")
    headers = make_auth_headers(agent_a["id"], priv_a, "POST", "/agent/ping", body, nonce="fixed-nonce-1")

    assert _send_ping(client, body, headers).status_code == 200
    replay = _send_ping(client, body, headers)
    assert replay.status_code == 401
    assert "Replayed nonce" in replay.json()["detail"]

    latest_log = client.get("/audit").json()[0]
    assert latest_log["outcome"] == "rejected"


def test_bad_signature_does_not_poison_valid_nonce(env):
    client, agent_a, priv_a, _, _ = env
    stranger_priv, _ = generate_keypair()
    body = json.dumps({"message": "real"}).encode("utf-8")

    # Bad actor tries to burn Agent A's nonce with a fake signature.
    bad_headers = make_auth_headers(agent_a["id"], stranger_priv, "POST", "/agent/ping", body, nonce="shared-nonce")
    assert _send_ping(client, body, bad_headers).status_code == 401

    # Agent A's real signed request with that same nonce still works.
    good_headers = make_auth_headers(agent_a["id"], priv_a, "POST", "/agent/ping", body, nonce="shared-nonce")
    assert _send_ping(client, body, good_headers).status_code == 200


def test_impersonation_by_registered_agent_logs_and_penalizes_b_never_a(env):
    client, agent_a, _, agent_b, priv_b = env
    body = json.dumps({"message": "pretending to be A"}).encode("utf-8")

    # Request claims X-Agent-Id = A, but is signed with registered agent B's private key.
    headers = make_auth_headers(agent_a["id"], priv_b, "POST", "/agent/ping", body)
    resp = _send_ping(client, body, headers)

    assert resp.status_code == 403
    assert "Impersonation detected" in resp.json()["detail"]

    updated_a = client.get(f"/agents/{agent_a['id']}").json()
    updated_b = client.get(f"/agents/{agent_b['id']}").json()

    assert updated_a["reputation"] == 20
    assert updated_b["reputation"] == max(0, 20 - IMPERSONATION_PENALTY)

    rep_events = client.get("/reputation-events").json()
    assert rep_events[0]["agent_name"] == "AgentB"
    assert rep_events[0]["source"] == "impersonation"
    assert "Impersonation" in rep_events[0]["reason"]

    log = client.get("/audit").json()[0]
    assert log["outcome"] == "impersonation_detected"
    assert log["actor"] == "AgentA"
    assert log["actual_signer"] == "AgentB"
    assert "AgentB" in log["reason"]
