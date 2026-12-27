"""Tests for Step 1: database schema, agent registration, and seeding."""

import base64
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import db
from app.crypto import generate_keypair, validate_public_key
from app.main import app
from seed import seed_agents


@pytest.fixture()
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_agentnet.db"
    monkeypatch.setenv("AGENTNET_DB_PATH", str(test_db))
    db.init_db(test_db)
    with TestClient(app) as test_client:
        yield test_client, test_db


def test_health(client):
    test_client, _ = client
    resp = test_client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_register_and_fetch_agent(client):
    test_client, _ = client
    _, pub_key = generate_keypair()

    resp = test_client.post(
        "/agents",
        json={
            "name": " Scout ",
            "owner": "team-search",
            "skills": ["find_links", "find_links", "summarize"],
            "permissions": ["read_public"],
            "public_key": pub_key,
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["name"] == "Scout"
    assert body["owner"] == "team-search"
    assert body["skills"] == ["find_links", "summarize"]
    assert body["permissions"] == ["read_public"]
    assert body["public_key"] == pub_key
    assert "private_key" not in body

    fetched = test_client.get(f"/agents/{body['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["name"] == "Scout"

    listing = test_client.get("/agents")
    assert listing.status_code == 200
    assert len(listing.json()) == 1


def test_rejects_private_key_field(client):
    test_client, _ = client
    priv_pem, pub_key = generate_keypair()

    resp = test_client.post(
        "/agents",
        json={
            "name": "CarelessBot",
            "owner": "team-oops",
            "skills": ["test"],
            "permissions": [],
            "public_key": pub_key,
            "private_key": priv_pem.decode("utf-8"),
        },
    )
    assert resp.status_code == 422


def test_rejects_invalid_public_keys(client):
    test_client, _ = client
    bad_keys = [
        "not-base64!!!",
        base64.b64encode(b"too-short").decode("ascii"),
        base64.b64encode(b"x" * 64).decode("ascii"),
    ]
    for idx, bad_key in enumerate(bad_keys):
        resp = test_client.post(
            "/agents",
            json={
                "name": f"BadKey{idx}",
                "owner": "team-bad",
                "skills": ["none"],
                "permissions": [],
                "public_key": bad_key,
            },
        )
        assert resp.status_code == 400


def test_rejects_duplicate_name_or_public_key(client):
    test_client, _ = client
    _, pub1 = generate_keypair()
    _, pub2 = generate_keypair()

    first = test_client.post(
        "/agents",
        json={
            "name": "Alpha",
            "owner": "owner-a",
            "skills": ["clean"],
            "permissions": ["read"],
            "public_key": pub1,
        },
    )
    assert first.status_code == 201

    dup_name = test_client.post(
        "/agents",
        json={
            "name": "Alpha",
            "owner": "owner-b",
            "skills": ["clean"],
            "permissions": ["read"],
            "public_key": pub2,
        },
    )
    assert dup_name.status_code == 409

    dup_key = test_client.post(
        "/agents",
        json={
            "name": "Beta",
            "owner": "owner-b",
            "skills": ["clean"],
            "permissions": ["read"],
            "public_key": pub1,
        },
    )
    assert dup_key.status_code == 409


def test_get_missing_agent_returns_404(client):
    test_client, _ = client
    resp = test_client.get("/agents/999")
    assert resp.status_code == 404


def test_schema_has_no_private_key_column(client):
    _, test_db = client
    with sqlite3.connect(test_db) as conn:
        columns = [row[1] for row in conn.execute("PRAGMA table_info(agents)").fetchall()]
    assert set(columns) == {
        "id",
        "name",
        "owner",
        "skills",
        "permissions",
        "public_key",
        "reputation",
        "stopped",
        "created_at",
    }
    assert not any("private" in col or "secret" in col for col in columns)


def test_seed_creates_three_agents_with_different_owners_and_local_keys(tmp_path):
    test_db = tmp_path / "seed.db"
    keys_dir = tmp_path / "keys"

    created = seed_agents(db_path=test_db, keys_dir=keys_dir)
    assert [a["name"] for a in created] == ["Cleaner", "Analyst", "Reporter"]

    owners = {a["owner"] for a in created}
    assert len(owners) == 3

    # Each saved private key matches the public key stored in SQLite.
    for agent in created:
        pem_path = keys_dir / f"{agent['name'].lower()}.pem"
        assert pem_path.exists()
        loaded_priv = serialization.load_pem_private_key(pem_path.read_bytes(), password=None)
        assert isinstance(loaded_priv, Ed25519PrivateKey)
        raw_pub = loaded_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        assert base64.b64encode(raw_pub).decode("ascii") == validate_public_key(agent["public_key"])

    # Running seed_agents a second time is safe and creates nothing new.
    second_run = seed_agents(db_path=test_db, keys_dir=keys_dir)
    assert second_run == []
    assert len(db.list_agents(db_path=test_db)) == 3
