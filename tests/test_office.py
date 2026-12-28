"""Tests for the single-file 2D /office view and its integration with real events."""

import re

from fastapi.testclient import TestClient

from app import db
from app.main import app
from attacks.bad_work import run_bad_work_attack
from attacks.fake_reviews import run_fake_reviews_attack
from attacks.impersonation import run_impersonation_attack
from pipeline import SAMPLE_CSV_PATH, run_pipeline
from seed import seed_agents


def test_office_page_served_single_html_no_external_libs(tmp_path, monkeypatch):
    test_db = tmp_path / "office.db"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    db.init_db(test_db)

    with TestClient(app) as client:
        resp = client.get("/office")
        assert resp.status_code == 200
        assert "text/html" in resp.headers["content-type"]
        html = resp.text

        # Required elements & controls
        assert "AgentNet — 2D Office" in html
        assert "CHECKER DESK" in html
        assert "BLOCKED CORNER" in html
        assert "Replay" in html
        assert "/agents" in html
        assert "/timeline" in html

        # No external scripts, stylesheets, or libraries
        assert not re.search(r"<script[^>]+src=", html, re.IGNORECASE)
        assert not re.search(r"<link[^>]+href=[\"']https?://", html, re.IGNORECASE)

        # Safe DOM text rendering (no raw innerHTML template interpolation)
        assert "textContent" in html
        assert "innerHTML =" not in html.replace('innerHTML = ""', "")


def test_office_apis_and_all_three_attacks_produce_real_events(tmp_path, monkeypatch):
    test_db = tmp_path / "office_live.db"
    keys_dir = tmp_path / "keys"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    seed_agents(db_path=test_db, keys_dir=keys_dir)

    with TestClient(app) as client:
        run_pipeline(client, SAMPLE_CSV_PATH.read_text(encoding="utf-8"), keys_dir=keys_dir)
        agents = client.get("/agents").json()
        timeline = client.get("/timeline").json()

        assert len(agents) == 3
        assert any(e["action"] == "POST /tasks" and "VERIFIED" in e["reason"] for e in timeline)
        assert any(e["kind"] == "reputation" for e in timeline)

    # Confirm all 3 standalone attack scripts still pass cleanly.
    imp = run_impersonation_attack()
    rev = run_fake_reviews_attack()
    bad = run_bad_work_attack()
    assert imp["verdict"] == "BLOCKED"
    assert rev["verdict"] == "BLOCKED"
    assert bad["verdict"] == "BLOCKED"
