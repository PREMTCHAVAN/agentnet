"""SQLite database setup and agent storage helpers for AgentNet.

The server stores only public agent profiles and Ed25519 public keys.
Private keys are never stored in this database.
"""

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "agentnet.db"


def get_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve which SQLite file to use (supports AGENTNET_DB_PATH for tests)."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.environ.get("AGENTNET_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(get_db_path(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path | None = None) -> None:
    """Create database tables if they do not exist yet."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS agents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                owner TEXT NOT NULL,
                skills TEXT NOT NULL,
                permissions TEXT NOT NULL,
                public_key TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        conn.commit()


def _row_to_agent(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "owner": row["owner"],
        "skills": json.loads(row["skills"]),
        "permissions": json.loads(row["permissions"]),
        "public_key": row["public_key"],
        "created_at": row["created_at"],
    }


def create_agent(
    name: str,
    owner: str,
    skills: list[str],
    permissions: list[str],
    public_key: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Insert a new agent row and return the saved public profile."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO agents (name, owner, skills, permissions, public_key)
            VALUES (?, ?, ?, ?, ?)
            """,
            (name, owner, json.dumps(skills), json.dumps(permissions), public_key),
        )
        agent_id = cursor.lastrowid
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        conn.commit()
    return _row_to_agent(row)


def list_agents(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM agents ORDER BY id ASC").fetchall()
    return [_row_to_agent(row) for row in rows]


def get_agent_by_id(agent_id: int, db_path: str | Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
    return _row_to_agent(row) if row else None


def get_agent_by_name(name: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM agents WHERE name = ?", (name,)).fetchone()
    return _row_to_agent(row) if row else None
