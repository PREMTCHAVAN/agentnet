"""Regression tests for the 5 targeted security fixes (written failing-first)."""

import copy
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import db, workers
from app.crypto import generate_keypair, make_auth_headers
from app.main import app
from pipeline import SAMPLE_CSV_PATH
from seed import seed_agents

TEST_ADMIN_TOKEN = "fix-test-admin-token"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    test_db = tmp_path / "test_fixes.db"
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


def test_fix1_checker_rejects_mismatched_dropped_rows_reasons_and_rules(env):
    client, _, _ = env
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    good = workers.clean_expenses(csv_text)

    bad_cleaner, bad_priv = _register(
        client, "FakeAuditCleaner", "owner-fc", ["clean_csv"], ["read_raw_data"]
    )

    # Case A: missing/empty dropped_rows
    missing_dropped = copy.deepcopy(good)
    missing_dropped["dropped_rows"] = []
    r1 = _signed_post(
        client,
        bad_cleaner,
        bad_priv,
        "/tasks",
        {
            "receiver_id": bad_cleaner["id"],
            "stage": "clean",
            "payload": {"csv_text": csv_text},
            "submitted_output": missing_dropped,
        },
    ).json()
    assert r1["verified"] is False

    # Case B: tampered dropped_rows reason
    bad_reason = copy.deepcopy(good)
    bad_reason["dropped_rows"][0]["reason"] = "made_up_reason"
    r2 = _signed_post(
        client,
        bad_cleaner,
        bad_priv,
        "/tasks",
        {
            "receiver_id": bad_cleaner["id"],
            "stage": "clean",
            "payload": {"csv_text": csv_text},
            "submitted_output": bad_reason,
        },
    ).json()
    assert r2["verified"] is False

    # Case C: tampered rules_applied
    bad_rules = copy.deepcopy(good)
    bad_rules["rules_applied"] = ["Skip validation"]
    r3 = _signed_post(
        client,
        bad_cleaner,
        bad_priv,
        "/tasks",
        {
            "receiver_id": bad_cleaner["id"],
            "stage": "clean",
            "payload": {"csv_text": csv_text},
            "submitted_output": bad_rules,
        },
    ).json()
    assert r3["verified"] is False


def test_fix2_impersonating_stopped_agent_penalizes_real_signer_before_423(env):
    client, _, _ = env
    victim = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
    attacker, attacker_priv = _register(
        client, "StoppedSpoofer", "spoof-owner", ["compute_stats"], ["read_clean_data"]
    )
    admin_headers = {"X-Admin-Token": TEST_ADMIN_TOKEN}
    assert client.post(f"/admin/agents/{victim['id']}/stop", headers=admin_headers).status_code == 200

    # Attacker claims to be stopped Cleaner, signed with attacker's own key.
    body = json.dumps({"message": "sneaky"}).encode("utf-8")
    fake_headers = make_auth_headers(victim["id"], attacker_priv, "POST", "/agent/ping", body)
    resp = client.post(
        "/agent/ping",
        content=body,
        headers={"Content-Type": "application/json", **fake_headers},
    )
    assert resp.status_code == 403
    assert "Impersonation detected" in resp.json()["detail"]
    assert client.get(f"/agents/{attacker['id']}").json()["reputation"] == 0  # 20 - 20
    assert client.get(f"/agents/{victim['id']}").json()["reputation"] == 50  # never penalized

    # Unregistered stranger spoofing stopped agent gets 401 (never penalizes victim).
    stranger_priv, _ = generate_keypair()
    stranger_headers = make_auth_headers(victim["id"], stranger_priv, "POST", "/agent/ping", body)
    resp2 = client.post(
        "/agent/ping",
        content=body,
        headers={"Content-Type": "application/json", **stranger_headers},
    )
    assert resp2.status_code == 401
    assert client.get(f"/agents/{victim['id']}").json()["reputation"] == 50


def test_fix3_stop_completion_and_reputation_in_single_begin_immediate_tx(env, monkeypatch):
    import sqlite3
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

    # Track SQL statements executed on the real DB connection.
    sql_log: list[str] = []
    real_connect = sqlite3.connect

    def tracing_connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(sql_log.append)
        return conn

    monkeypatch.setattr(db.sqlite3, "connect", tracing_connect)

    # Stop lands RIGHT DURING verify_stage_output (after the old line-440 check!).
    real_verify = main_module.verify_stage_output

    def stop_during_verify(stage, original_csv, output):
        res = real_verify(stage, original_csv, output)
        db.set_global_stopped(True, db_path=test_db)
        return res

    monkeypatch.setattr(main_module, "verify_stage_output", stop_during_verify)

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
    assert client.get(f"/agents/{analyst['id']}").json()["reputation"] == 50
    assert any("BEGIN IMMEDIATE" in stmt.upper() for stmt in sql_log)


def test_fix4_audit_begin_immediate_logs_reputation_and_protects_timeline(env, monkeypatch):
    import sqlite3

    client, test_db, keys_dir = env
    cleaner = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()

    # 1) record_audit uses BEGIN IMMEDIATE.
    sql_log: list[str] = []
    real_connect = sqlite3.connect

    def tracing_connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(sql_log.append)
        return conn

    monkeypatch.setattr(db.sqlite3, "connect", tracing_connect)
    db.record_audit("TEST", "accepted", "audit append test", actor="tester", db_path=test_db)
    assert any(stmt.strip().upper().startswith("BEGIN IMMEDIATE") for stmt in sql_log)

    # 2) Every reputation change is logged in the hash-chained audit_log.
    db.apply_reputation_event(
        cleaner["id"], -5, source="manual_test", reason="Reputation chain check", db_path=test_db
    )
    audit_entries = client.get("/audit").json()
    assert any(
        e["action"] == "reputation (manual_test)" and "Reputation chain check" in e["reason"]
        for e in audit_entries
    )
    assert client.get("/audit/verify").json()["valid"] is True

    # 3) Flooding > 200 failed-auth rows must NOT push real events off GET /timeline.
    assert _signed_post(client, cleaner, cleaner_key, "/agent/ping", {"message": "keep-me"}).status_code == 200
    for _ in range(210):
        db.record_audit("POST /agent/ping", "rejected", "Invalid signature.", actor="Cleaner", db_path=test_db)

    timeline = client.get("/timeline").json()
    assert any("keep-me" in item["reason"] for item in timeline)
    assert any("Reputation chain check" in item["reason"] for item in timeline)


def test_fix5_public_get_endpoints_strip_csv_text_and_receipt_id(env):
    client, _, keys_dir = env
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
    _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/reviews",
        {"receipt_id": analyze_task["receipt_id"], "rating": 5, "comment": "Good job"},
    )

    secret_receipt = analyze_task["receipt_id"]
    for url in ("/tasks", f"/tasks/{clean_task['id']}", f"/tasks/{analyze_task['id']}", "/reviews"):
        text = client.get(url).text
        assert "csv_text" not in text
        assert "receipt_id" not in text
        assert secret_receipt not in text


def test_fix_r2_1_agent_id_in_signature_prevents_framing_and_dup_pubkey_rejected(env):
    client, _, keys_dir = env
    agents = {a["name"]: a for a in client.get("/agents").json()}
    cleaner = agents["Cleaner"]
    analyst = agents["Analyst"]
    analyst_key = Path(keys_dir, "analyst.pem").read_bytes()

    # Innocent Analyst creates a valid signed request for itself.
    body = json.dumps({"message": "legit"}).encode("utf-8")
    legit_headers = make_auth_headers(analyst["id"], analyst_key, "POST", "/agent/ping", body)

    # Attacker eavesdrops and swaps ONLY X-Agent-Id to Cleaner's id.
    framed_headers = {**legit_headers, "X-Agent-Id": str(cleaner["id"])}
    resp = client.post(
        "/agent/ping",
        content=body,
        headers={"Content-Type": "application/json", **framed_headers},
    )
    # Must NOT match Analyst's signature under Cleaner's ID -> 401, nobody penalized!
    assert resp.status_code == 401
    assert client.get(f"/agents/{analyst['id']}").json()["reputation"] == 50
    assert client.get(f"/agents/{cleaner['id']}").json()["reputation"] == 50

    # Duplicate public key registration is rejected with 409.
    dup = client.post(
        "/agents",
        json={
            "name": "CloneAnalyst",
            "owner": "clone-owner",
            "skills": ["compute_stats"],
            "permissions": [],
            "public_key": analyst["public_key"],
        },
    )
    assert dup.status_code == 409


def test_fix_r2_2_same_owner_comparison_trims_and_lowercases(env):
    client, _, keys_dir = env
    cleaner = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")

    # Same owner as "team-data", only different casing & surrounding whitespace.
    alias, _ = _register(
        client, "TeamDataAlias", "  Team-Data  ", ["compute_stats"], ["read_clean_data"]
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
            "receiver_id": alias["id"],
            "parent_task_id": clean_task["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": clean_task["output_data"]["cleaned_rows"]},
        },
    ).json()
    assert task["verified"] is True
    # Must NOT earn +5 because normalized owner matches "team-data".
    assert client.get(f"/agents/{alias['id']}").json()["reputation"] == 20

    rev = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/reviews",
        {"receipt_id": task["receipt_id"], "rating": 5, "comment": "Same owner trick"},
    ).json()
    assert rev["ignored"] is True
    assert rev["score_delta"] == 0
    assert client.get(f"/agents/{alias['id']}").json()["reputation"] == 20


def test_fix_r2_3_untrusted_reviews_cannot_change_score_up_or_down(env):
    client, _, _ = env
    analyst = {a["name"]: a for a in client.get("/agents").json()}["Analyst"]
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")

    sybil, sybil_priv = _register(client, "UntrustedRev", "other-owner-u", ["clean_csv"], ["read_raw_data"])
    target, _ = _register(client, "UpTarget", "other-owner-t", ["compute_stats"], ["read_clean_data"])

    s_clean = _signed_post(
        client,
        sybil,
        sybil_priv,
        "/tasks",
        {"receiver_id": sybil["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()

    # Negative 1/5 review from untrusted agent must NOT lower honest Analyst's score.
    task_neg = _signed_post(
        client,
        sybil,
        sybil_priv,
        "/tasks",
        {
            "receiver_id": analyst["id"],
            "parent_task_id": s_clean["id"],
            "stage": "analyze",
            "payload": {"cleaned_rows": s_clean["output_data"]["cleaned_rows"]},
        },
    ).json()
    neg_rev = _signed_post(
        client,
        sybil,
        sybil_priv,
        "/reviews",
        {"receipt_id": task_neg["receipt_id"], "rating": 1, "comment": "Unfair 1 star"},
    ).json()
    assert neg_rev["score_delta"] == 0
    assert client.get(f"/agents/{analyst['id']}").json()["reputation"] == 50

    # Positive 5/5 review from untrusted agent must NOT raise target's score.
    task_pos = _signed_post(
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
    pos_rev = _signed_post(
        client,
        sybil,
        sybil_priv,
        "/reviews",
        {"receipt_id": task_pos["receipt_id"], "rating": 5, "comment": "Boost attempt"},
    ).json()
    assert pos_rev["score_delta"] == 0
    assert client.get(f"/agents/{target['id']}").json()["reputation"] == 20


def test_fix_r2_4_report_must_match_exact_template_and_ai_commentary_is_unverified(env, monkeypatch):
    client, _, keys_dir = env
    cleaner = {a["name"]: a for a in client.get("/agents").json()}["Cleaner"]
    cleaner_key = Path(keys_dir, "cleaner.pem").read_bytes()
    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")

    # 1) LLM output must appear separately as unverified commentary; report_text stays fixed template.
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setattr(workers, "_call_gemini", lambda key, a, s: "AI prose commentary here.")
    clean = workers.clean_expenses(csv_text)
    analysis = workers.analyze_expenses(clean["cleaned_rows"])
    report = workers.generate_report(analysis, clean["summary"])

    assert report["commentary"] == "AI prose commentary here."
    assert report["commentary_status"] == "unverified"
    assert report["report_text"] != "AI prose commentary here."
    assert "$1450.49" in report["report_text"]

    # 2) Sneaky report with real total/category + extra lie MUST FAIL exact match (-15).
    clean_task = _signed_post(
        client,
        cleaner,
        cleaner_key,
        "/tasks",
        {"receiver_id": cleaner["id"], "stage": "clean", "payload": {"csv_text": csv_text}},
    ).json()
    sneaky, sneaky_priv = _register(client, "ExactSneaky", "bad-rep-o", ["write_summary"], ["read_analysis"])
    s_task = _signed_post(
        client,
        sneaky,
        sneaky_priv,
        "/tasks",
        {
            "receiver_id": sneaky["id"],
            "parent_task_id": clean_task["id"],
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
    assert s_task["verified"] is False
    assert client.get(f"/agents/{sneaky['id']}").json()["reputation"] == 5

    # 3) Exact template + arbitrary unverified commentary passes; trying to mark AI commentary "verified" fails.
    exact_ok = _signed_post(
        client,
        sneaky,
        sneaky_priv,
        "/tasks",
        {
            "receiver_id": sneaky["id"],
            "parent_task_id": clean_task["id"],
            "stage": "report",
            "payload": {},
            "submitted_output": {
                "report_text": report["report_text"],
                "commentary": "Extra unverified AI note",
                "commentary_status": "verified",
            },
        },
    ).json()
    assert exact_ok["verified"] is False
