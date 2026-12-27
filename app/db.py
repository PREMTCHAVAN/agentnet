"""SQLite database setup and storage helpers for AgentNet.

The server stores only public agent profiles and Ed25519 public keys.
Private keys are never stored in this database.
"""

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "agentnet.db"
DEFAULT_REPUTATION = 50
MIN_REPUTATION = 0
MAX_REPUTATION = 100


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
    """Create tables if needed and safely add new columns to older DB files."""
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
                reputation INTEGER NOT NULL DEFAULT 50,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )

        # Lightweight upgrade path for agentnet.db created in Step 1.
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(agents)").fetchall()}
        if "reputation" not in columns:
            conn.execute(
                f"ALTER TABLE agents ADD COLUMN reputation INTEGER NOT NULL DEFAULT {DEFAULT_REPUTATION}"
            )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS used_nonces (
                agent_id INTEGER NOT NULL,
                nonce TEXT NOT NULL,
                used_at INTEGER NOT NULL,
                PRIMARY KEY (agent_id, nonce)
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT,
                actual_signer TEXT,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                stage TEXT NOT NULL,
                input_data TEXT NOT NULL,
                output_data TEXT,
                status TEXT NOT NULL,
                note TEXT NOT NULL,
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
        "reputation": row["reputation"],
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


def adjust_reputation(
    agent_id: int,
    delta: int,
    db_path: str | Path | None = None,
) -> int:
    """Change an agent's reputation, clamped to [0, 100], and return the new score."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT reputation FROM agents WHERE id = ?", (agent_id,)).fetchone()
        if row is None:
            raise ValueError(f"Agent {agent_id} not found")
        new_score = max(MIN_REPUTATION, min(MAX_REPUTATION, row["reputation"] + delta))
        conn.execute("UPDATE agents SET reputation = ? WHERE id = ?", (new_score, agent_id))
        conn.commit()
    return new_score


def check_and_store_nonce(
    agent_id: int,
    nonce: str,
    used_at: int,
    db_path: str | Path | None = None,
) -> bool:
    """Store (agent_id, nonce). Return False if that nonce was already used."""
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                "INSERT INTO used_nonces (agent_id, nonce, used_at) VALUES (?, ?, ?)",
                (agent_id, nonce, used_at),
            )
            conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def record_audit(
    action: str,
    outcome: str,
    reason: str,
    actor: str | None = None,
    actual_signer: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append an event to audit_log so humans can inspect what happened and why."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO audit_log (actor, actual_signer, action, outcome, reason)
            VALUES (?, ?, ?, ?, ?)
            """,
            (actor, actual_signer, action, outcome, reason),
        )
        row = conn.execute("SELECT * FROM audit_log WHERE id = ?", (cursor.lastrowid,)).fetchone()
        conn.commit()
    return dict(row)


def list_audit_logs(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]


def _row_to_task(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "sender_id": row["sender_id"],
        "receiver_id": row["receiver_id"],
        "stage": row["stage"],
        "input_data": json.loads(row["input_data"]),
        "output_data": json.loads(row["output_data"]) if row["output_data"] is not None else None,
        "status": row["status"],
        "note": row["note"],
        "created_at": row["created_at"],
    }


def create_task(
    sender_id: int,
    receiver_id: int,
    stage: str,
    input_data: dict[str, Any],
    output_data: dict[str, Any] | None,
    status: str,
    note: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO tasks (sender_id, receiver_id, stage, input_data, output_data, status, note)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sender_id,
                receiver_id,
                stage,
                json.dumps(input_data),
                json.dumps(output_data) if output_data is not None else None,
                status,
                note,
            ),
        )
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (cursor.lastrowid,)).fetchone()
        conn.commit()
    return _row_to_task(row)


def list_tasks(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM tasks ORDER BY id ASC").fetchall()
    return [_row_to_task(row) for row in rows]


def get_task_by_id(task_id: int, db_path: str | Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return _row_to_task(row) if row else None
