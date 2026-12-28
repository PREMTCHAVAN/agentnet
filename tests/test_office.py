"""Tests for the upgraded 1920x1080 /office page and admin script runner endpoints."""

import re
import socket
import threading
import time

import httpx
import uvicorn
from fastapi.testclient import TestClient

from app import db
from app.main import app
from attacks.bad_work import run_bad_work_attack
from attacks.fake_reviews import run_fake_reviews_attack
from attacks.impersonation import run_impersonation_attack
from pipeline import SAMPLE_CSV_PATH, run_pipeline
from seed import seed_agents


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_office_page_layout_controls_and_safety(tmp_path, monkeypatch):
    test_db = tmp_path / "office.db"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    db.init_db(test_db)

    with TestClient(app) as client:
        resp = client.get("/office")
        assert resp.status_code == 200
        assert "text/html" in resp.headers["content-type"]
        html = resp.text

        # Zones, buttons, token field, verdict/output panel, and replay button
        for expected in (
            "AgentNet Office",
            "CHECKER DESK",
            "BLOCKED CORNER",
            "Run Task",
            "Impersonation",
            "Fake Reviews",
            "Bad Work",
            "Stop All",
            "Resume",
            "Replay",
            "Script Output",
            "Agent Inspector",
            'type="password"',
            "/admin/run/task",
            "/admin/run/impersonation",
            "/admin/run/fake_reviews",
            "/admin/run/bad_work",
            "/agents",
            "/timeline",
        ):
            assert expected in html, f"Missing {expected} in office.html"

        # No external scripts, stylesheets, or libraries
        assert not re.search(r"<script[^>]+src=", html, re.IGNORECASE)
        assert not re.search(r"<link[^>]+href=[\"']https?://", html, re.IGNORECASE)

        # Safe DOM text rendering (no raw innerHTML template interpolation)
        assert "textContent" in html
        assert "innerHTML =" not in html.replace('innerHTML = ""', "")


def test_admin_run_endpoint_auth_and_allowlist(tmp_path, monkeypatch):
    test_db = tmp_path / "office_auth.db"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    monkeypatch.setenv("AGENTNET_ADMIN_TOKEN", "runner-secret")
    db.init_db(test_db)

    with TestClient(app) as client:
        assert client.post("/admin/run/impersonation").status_code == 403
        assert (
            client.post("/admin/run/impersonation", headers={"X-Admin-Token": "wrong"}).status_code
            == 403
        )
        assert (
            client.post(
                "/admin/run/not_allowed;rm -rf /",
                headers={"X-Admin-Token": "runner-secret"},
            ).status_code
            == 404
        )

        monkeypatch.delenv("AGENTNET_ADMIN_TOKEN", raising=False)
        assert (
            client.post("/admin/run/task", headers={"X-Admin-Token": "runner-secret"}).status_code
            == 503
        )


def test_admin_run_scripts_target_live_server_and_cli_still_works(tmp_path, monkeypatch):
    test_db = tmp_path / "live_office.db"
    test_keys = tmp_path / "keys"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    monkeypatch.setenv("AGENTNET_KEYS_DIR", str(test_keys))
    monkeypatch.setenv("AGENTNET_ADMIN_TOKEN", "live-test-token")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    seed_agents(db_path=test_db, keys_dir=test_keys)

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        # Wait briefly for server socket to listen
        for _ in range(30):
            try:
                if httpx.get(f"{base_url}/health", timeout=1.0).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)

        headers = {"X-Admin-Token": "live-test-token"}
        with httpx.Client(base_url=base_url, timeout=60.0) as client:
            for action, expected_verdict in (
                ("task", "COMPLETED"),
                ("impersonation", "BLOCKED"),
                ("fake_reviews", "BLOCKED"),
                ("bad_work", "BLOCKED"),
            ):
                resp = client.post(f"/admin/run/{action}", headers=headers)
                assert resp.status_code == 200, resp.text
                data = resp.json()
                assert data["exit_code"] == 0, data["output"]
                assert data["verdict"] == expected_verdict, data["output"]

            agents = client.get("/agents").json()
            timeline = client.get("/timeline").json()
            # Attackers were really registered on THIS live server (not a throwaway temp DB).
            names = {a["name"] for a in agents}
            assert {"Cleaner", "Analyst", "Reporter", "Mallory", "ShadeAnalyst", "BadCleaner"}.issubset(names)
            assert any(e["outcome"] == "impersonation_detected" for e in timeline)
            assert any("FAILED verification" in e["reason"] for e in timeline)
    finally:
        server.should_exit = True
        thread.join(timeout=5)

    # Standalone CLI mode (isolated temp DBs) still works identically.
    assert run_impersonation_attack()["verdict"] == "BLOCKED"
    assert run_fake_reviews_attack()["verdict"] == "BLOCKED"
    assert run_bad_work_attack()["verdict"] == "BLOCKED"
