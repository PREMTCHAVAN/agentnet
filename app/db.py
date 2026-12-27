"""SQLite database setup and storage helpers for AgentNet.

The server stores only public agent profiles and Ed25519 public keys.
Private keys are never stored in this database.
"""

import hashlib
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "agentnet.db"
DEFAULT_REPUTATION = 20
SEEDED_TRUSTED_REPUTATION = 50
TRUSTED_THRESHOLD = 40
MIN_REPUTATION = 0
MAX_REPUTATION = 100
PASS_GAIN = 5
FAIL_PENALTY = 15
GENESIS_HASH = "0" * 64


def get_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve which SQLite file to use (supports AGENTNET_DB_PATH for tests)."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.environ.get("AGENTNET_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


@contextmanager
def get_connection(db_path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(get_db_path(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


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
                reputation INTEGER NOT NULL DEFAULT 20,
                stopped INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )

        # Lightweight upgrade path for older agentnet.db files.
        agent_cols = {row["name"] for row in conn.execute("PRAGMA table_info(agents)").fetchall()}
        if "reputation" not in agent_cols:
            conn.execute(
                f"ALTER TABLE agents ADD COLUMN reputation INTEGER NOT NULL DEFAULT {DEFAULT_REPUTATION}"
            )
        if "stopped" not in agent_cols:
            conn.execute("ALTER TABLE agents ADD COLUMN stopped INTEGER NOT NULL DEFAULT 0")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS system_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT OR IGNORE INTO system_state (key, value) VALUES ('global_stopped', '0')"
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
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                prev_hash TEXT NOT NULL DEFAULT '',
                entry_hash TEXT NOT NULL DEFAULT ''
            )
            """
        )

        audit_cols = {row["name"] for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
        if "prev_hash" not in audit_cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
        if "entry_hash" not in audit_cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''")

        # Backfill hash chain for any older pre-Step-7 rows missing hashes.
        missing_hashes = conn.execute(
            "SELECT COUNT(*) AS cnt FROM audit_log WHERE entry_hash = ''"
        ).fetchone()["cnt"]
        if missing_hashes:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            prev = GENESIS_HASH
            for r in rows:
                h = _compute_audit_hash(
                    prev, r["actor"], r["actual_signer"], r["action"], r["outcome"], r["reason"], r["created_at"]
                )
                conn.execute(
                    "UPDATE audit_log SET prev_hash = ?, entry_hash = ? WHERE id = ?",
                    (prev, h, r["id"]),
                )
                prev = h

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                parent_task_id INTEGER,
                stage TEXT NOT NULL,
                input_data TEXT NOT NULL,
                output_data TEXT,
                status TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
                receipt_id TEXT UNIQUE,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )

        task_cols = {row["name"] for row in conn.execute("PRAGMA table_info(tasks)").fetchall()}
        if "parent_task_id" not in task_cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN parent_task_id INTEGER")
        if "verified" not in task_cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN verified INTEGER NOT NULL DEFAULT 0")
        if "receipt_id" not in task_cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN receipt_id TEXT")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL UNIQUE,
                receipt_id TEXT NOT NULL,
                reviewer_id INTEGER NOT NULL,
                target_id INTEGER NOT NULL,
                rating INTEGER NOT NULL,
                comment TEXT NOT NULL,
                ignored INTEGER NOT NULL DEFAULT 0,
                score_delta INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reputation_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                agent_name TEXT NOT NULL,
                source TEXT NOT NULL,
                actor_id INTEGER,
                actor_name TEXT,
                task_id INTEGER,
                delta INTEGER NOT NULL,
                old_score INTEGER NOT NULL,
                new_score INTEGER NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )


def _row_to_agent(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "owner": row["owner"],
        "skills": json.loads(row["skills"]),
        "permissions": json.loads(row["permissions"]),
        "public_key": row["public_key"],
        "reputation": row["reputation"],
        "stopped": bool(row["stopped"]),
        "created_at": row["created_at"],
    }


def create_agent(
    name: str,
    owner: str,
    skills: list[str],
    permissions: list[str],
    public_key: str,
    reputation: int = DEFAULT_REPUTATION,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Insert a new agent row and return the saved public profile."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO agents (name, owner, skills, permissions, public_key, reputation)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (name, owner, json.dumps(skills), json.dumps(permissions), public_key, reputation),
        )
        agent_id = cursor.lastrowid
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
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


def set_agent_stopped(
    agent_id: int,
    stopped: bool,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        conn.execute("UPDATE agents SET stopped = ? WHERE id = ?", (int(stopped), agent_id))
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
    return _row_to_agent(row) if row else None


def is_global_stopped(db_path: str | Path | None = None) -> bool:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT value FROM system_state WHERE key = 'global_stopped'"
        ).fetchone()
    return bool(row and row["value"] == "1")


def set_global_stopped(stopped: bool, db_path: str | Path | None = None) -> bool:
    with get_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO system_state (key, value) VALUES ('global_stopped', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ("1" if stopped else "0",),
        )
    return stopped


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
    return new_score


def count_positive_gains_for_pair(
    actor_id: int,
    target_id: int,
    db_path: str | Path | None = None,
) -> int:
    """Count prior positive score changes given from actor_id to target_id."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM reputation_events
            WHERE actor_id = ? AND agent_id = ? AND delta > 0
            """,
            (actor_id, target_id),
        ).fetchone()
    return int(row["cnt"])


def apply_reputation_event(
    agent_id: int,
    delta: int,
    source: str,
    reason: str,
    actor_id: int | None = None,
    actor_name: str | None = None,
    task_id: int | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Update an agent's reputation (0-100) and record it in both tables in one BEGIN IMMEDIATE tx."""
    conn = sqlite3.connect(get_db_path(db_path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT name, reputation FROM agents WHERE id = ?", (agent_id,)
        ).fetchone()
        if row is None:
            raise ValueError(f"Agent {agent_id} not found")
        old_score = int(row["reputation"])
        new_score = max(MIN_REPUTATION, min(MAX_REPUTATION, old_score + delta))
        applied_delta = new_score - old_score
        conn.execute("UPDATE agents SET reputation = ? WHERE id = ?", (new_score, agent_id))
        cursor = conn.execute(
            """
            INSERT INTO reputation_events (
                agent_id, agent_name, source, actor_id, actor_name,
                task_id, delta, old_score, new_score, reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                agent_id,
                row["name"],
                source,
                actor_id,
                actor_name,
                task_id,
                applied_delta,
                old_score,
                new_score,
                reason,
            ),
        )
        _append_audit_in_tx(
            conn,
            action=f"reputation ({source})",
            outcome=f"{old_score} -> {new_score} ({applied_delta:+d})",
            reason=reason,
            actor=row["name"],
            actual_signer=actor_name,
        )
        event_row = conn.execute(
            "SELECT * FROM reputation_events WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
        conn.execute("COMMIT")
        return dict(event_row)
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def list_reputation_events(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM reputation_events ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]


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
        return True
    except sqlite3.IntegrityError:
        return False


def _compute_audit_hash(
    prev_hash: str,
    actor: str | None,
    actual_signer: str | None,
    action: str,
    outcome: str,
    reason: str,
    created_at: str,
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "actor": actor,
        "actual_signer": actual_signer,
        "action": action,
        "outcome": outcome,
        "reason": reason,
        "created_at": created_at,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _append_audit_in_tx(
    conn: sqlite3.Connection,
    action: str,
    outcome: str,
    reason: str,
    actor: str | None = None,
    actual_signer: str | None = None,
) -> dict[str, Any]:
    """Append a hash-chained audit_log row inside an active BEGIN IMMEDIATE transaction."""
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    last = conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["entry_hash"] if last and last["entry_hash"] else GENESIS_HASH
    entry_hash = _compute_audit_hash(
        prev_hash, actor, actual_signer, action, outcome, reason, created_at
    )
    cursor = conn.execute(
        """
        INSERT INTO audit_log (
            actor, actual_signer, action, outcome, reason, created_at, prev_hash, entry_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (actor, actual_signer, action, outcome, reason, created_at, prev_hash, entry_hash),
    )
    row = conn.execute("SELECT * FROM audit_log WHERE id = ?", (cursor.lastrowid,)).fetchone()
    return dict(row)


def record_audit(
    action: str,
    outcome: str,
    reason: str,
    actor: str | None = None,
    actual_signer: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append a hash-chained event to audit_log inside a BEGIN IMMEDIATE transaction."""
    conn = sqlite3.connect(get_db_path(db_path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        entry = _append_audit_in_tx(conn, action, outcome, reason, actor, actual_signer)
        conn.execute("COMMIT")
        return entry
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def verify_audit_log(db_path: str | Path | None = None) -> dict[str, Any]:
    """Verify every audit_log row's SHA-256 hash and link to the previous row."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()

    expected_prev = GENESIS_HASH
    checked = 0
    for row in rows:
        checked += 1
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "checked_entries": checked,
                "head_hash": expected_prev,
                "broken_at_id": row["id"],
                "reason": (
                    f"Entry #{row['id']} prev_hash mismatch "
                    "(previous entry was modified, deleted, or reordered)."
                ),
            }
        expected_hash = _compute_audit_hash(
            row["prev_hash"],
            row["actor"],
            row["actual_signer"],
            row["action"],
            row["outcome"],
            row["reason"],
            row["created_at"],
        )
        if row["entry_hash"] != expected_hash:
            return {
                "valid": False,
                "checked_entries": checked,
                "head_hash": expected_prev,
                "broken_at_id": row["id"],
                "reason": f"Entry #{row['id']} hash mismatch (entry data was modified).",
            }
        expected_prev = row["entry_hash"]

    return {
        "valid": True,
        "checked_entries": checked,
        "head_hash": expected_prev,
        "broken_at_id": None,
        "reason": f"All {checked} audit log entries verified intact.",
    }


def list_audit_logs(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]


def _row_to_task(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "sender_id": row["sender_id"],
        "receiver_id": row["receiver_id"],
        "parent_task_id": row["parent_task_id"],
        "stage": row["stage"],
        "input_data": json.loads(row["input_data"]),
        "output_data": json.loads(row["output_data"]) if row["output_data"] is not None else None,
        "status": row["status"],
        "verified": bool(row["verified"]),
        "receipt_id": row["receipt_id"],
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
    parent_task_id: int | None = None,
    verified: bool = False,
    receipt_id: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO tasks (
                sender_id, receiver_id, parent_task_id, stage,
                input_data, output_data, status, verified, receipt_id, note
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sender_id,
                receiver_id,
                parent_task_id,
                stage,
                json.dumps(input_data),
                json.dumps(output_data) if output_data is not None else None,
                status,
                int(verified),
                receipt_id,
                note,
            ),
        )
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (cursor.lastrowid,)).fetchone()
    return _row_to_task(row)


def list_tasks(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM tasks ORDER BY id ASC").fetchall()
    return [_row_to_task(row) for row in rows]


def get_task_by_id(task_id: int, db_path: str | Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return _row_to_task(row) if row else None


def get_task_by_receipt(receipt_id: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM tasks WHERE receipt_id = ?", (receipt_id,)).fetchone()
    return _row_to_task(row) if row else None


def complete_task_if_active(
    sender_id: int,
    receiver_id: int,
    parent_task_id: int | None,
    stage: str,
    input_data: dict[str, Any],
    output_data: dict[str, Any],
    verified: bool,
    receipt_id: str | None,
    note: str,
    check_reason: str,
    base_gain: int = PASS_GAIN,
    fail_penalty: int = FAIL_PENALTY,
    trusted_threshold: int = TRUSTED_THRESHOLD,
    db_path: str | Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None, bool]:
    """Atomically check stop flags, insert the task, and apply reputation in one BEGIN IMMEDIATE tx.

    Returns (task_dict, reputation_event_or_None, aborted_by_stop).
    """
    conn = sqlite3.connect(get_db_path(db_path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        global_row = conn.execute(
            "SELECT value FROM system_state WHERE key = 'global_stopped'"
        ).fetchone()
        sender_row = conn.execute(
            "SELECT id, name, owner, reputation, stopped FROM agents WHERE id = ?",
            (sender_id,),
        ).fetchone()
        receiver_row = conn.execute(
            "SELECT id, name, owner, reputation, stopped FROM agents WHERE id = ?",
            (receiver_id,),
        ).fetchone()

        is_stopped = (
            bool(global_row and global_row["value"] == "1")
            or sender_row is None
            or receiver_row is None
            or bool(sender_row["stopped"])
            or bool(receiver_row["stopped"])
        )
        if is_stopped:
            abort_reason = "Task aborted mid-task because a human stopped the network or a participating agent."
            cursor = conn.execute(
                """
                INSERT INTO tasks (
                    sender_id, receiver_id, parent_task_id, stage,
                    input_data, output_data, status, verified, receipt_id, note
                )
                VALUES (?, ?, ?, ?, ?, NULL, 'stopped_mid_task', 0, NULL, ?)
                """,
                (sender_id, receiver_id, parent_task_id, stage, json.dumps(input_data), abort_reason),
            )
            task_row = conn.execute("SELECT * FROM tasks WHERE id = ?", (cursor.lastrowid,)).fetchone()
            conn.execute("COMMIT")
            return _row_to_task(task_row), None, True

        task_status = "verified" if verified else "failed_verification"
        cursor = conn.execute(
            """
            INSERT INTO tasks (
                sender_id, receiver_id, parent_task_id, stage,
                input_data, output_data, status, verified, receipt_id, note
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sender_id,
                receiver_id,
                parent_task_id,
                stage,
                json.dumps(input_data),
                json.dumps(output_data),
                task_status,
                int(verified),
                receipt_id,
                note,
            ),
        )
        task_id = cursor.lastrowid
        task_row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()

        if verified:
            if sender_row["owner"].strip().lower() == receiver_row["owner"].strip().lower():
                delta = 0
                rep_reason = (
                    f"Task {task_id} ({stage}) passed verification. "
                    f"Same-owner gain ignored ({sender_row['owner']} -> {receiver_row['owner']})."
                )
            elif int(sender_row["reputation"]) < trusted_threshold:
                delta = 0
                rep_reason = (
                    f"Task {task_id} ({stage}) passed verification. "
                    f"Requester {sender_row['name']} is not yet trusted "
                    f"(reputation {sender_row['reputation']} < {trusted_threshold}); gain is +0."
                )
            else:
                prior_gains = int(
                    conn.execute(
                        "SELECT COUNT(*) AS cnt FROM reputation_events "
                        "WHERE actor_id = ? AND agent_id = ? AND delta > 0",
                        (sender_id, receiver_id),
                    ).fetchone()["cnt"]
                )
                delta = base_gain // (2 ** prior_gains)
                if prior_gains == 0:
                    rep_reason = (
                        f"Task {task_id} ({stage}) passed verification. "
                        f"Trusted requester {sender_row['name']} ({sender_row['reputation']}) "
                        f"-> first verified gain (+{delta})."
                    )
                else:
                    rep_reason = (
                        f"Task {task_id} ({stage}) passed verification. "
                        f"Trusted requester {sender_row['name']} ({sender_row['reputation']}) "
                        f"-> repeated pair #{prior_gains + 1}, gain shrunk to +{delta}."
                    )
        else:
            delta = -fail_penalty
            rep_reason = (
                f"Task {task_id} ({stage}) FAILED verification (-{fail_penalty}): {check_reason}"
            )

        old_score = int(receiver_row["reputation"])
        new_score = max(MIN_REPUTATION, min(MAX_REPUTATION, old_score + delta))
        applied_delta = new_score - old_score
        conn.execute("UPDATE agents SET reputation = ? WHERE id = ?", (new_score, receiver_id))
        ev_cursor = conn.execute(
            """
            INSERT INTO reputation_events (
                agent_id, agent_name, source, actor_id, actor_name,
                task_id, delta, old_score, new_score, reason
            )
            VALUES (?, ?, 'verification', ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                receiver_id,
                receiver_row["name"],
                sender_id,
                sender_row["name"],
                task_id,
                applied_delta,
                old_score,
                new_score,
                rep_reason,
            ),
        )
        _append_audit_in_tx(
            conn,
            action="reputation (verification)",
            outcome=f"{old_score} -> {new_score} ({applied_delta:+d})",
            reason=rep_reason,
            actor=receiver_row["name"],
            actual_signer=sender_row["name"],
        )
        ev_row = conn.execute(
            "SELECT * FROM reputation_events WHERE id = ?", (ev_cursor.lastrowid,)
        ).fetchone()
        conn.execute("COMMIT")
        return _row_to_task(task_row), dict(ev_row), False
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def create_review(
    task_id: int,
    receipt_id: str,
    reviewer_id: int,
    target_id: int,
    rating: int,
    comment: str,
    ignored: bool,
    score_delta: int,
    reason: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO reviews (
                task_id, receipt_id, reviewer_id, target_id,
                rating, comment, ignored, score_delta, reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                receipt_id,
                reviewer_id,
                target_id,
                rating,
                comment,
                int(ignored),
                score_delta,
                reason,
            ),
        )
        row = conn.execute("SELECT * FROM reviews WHERE id = ?", (cursor.lastrowid,)).fetchone()
    data = dict(row)
    data["ignored"] = bool(data["ignored"])
    return data


def list_reviews(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM reviews ORDER BY id DESC").fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["ignored"] = bool(item["ignored"])
        result.append(item)
    return result


_FAILED_AUTH_REASONS = (
    "Missing required signature headers",
    "X-Nonce cannot be blank.",
    "X-Agent-Id must be an integer.",
    "Unknown agent ID.",
    "X-Timestamp must be an integer Unix timestamp.",
    "Signature timestamp is outside the allowed",
    "Invalid signature.",
    "Replayed nonce:",
    "Invalid or missing X-Admin-Token.",
)
MAX_FAILED_AUTH_IN_TIMELINE = 20


def _is_failed_auth_entry(item: dict[str, Any]) -> bool:
    if item["outcome"] != "rejected":
        return False
    reason = item["reason"] or ""
    return any(reason.startswith(prefix) for prefix in _FAILED_AUTH_REASONS)


def build_timeline(limit: int = 200, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Combine audit log and reputation changes into one newest-first timeline.

    Caps failed-auth noise so spoof/auth floods cannot push real events off the dashboard.
    """
    all_audit = list_audit_logs(db_path)
    regular_audit: list[dict[str, Any]] = []
    failed_auth_audit: list[dict[str, Any]] = []
    for item in all_audit:
        if _is_failed_auth_entry(item):
            if len(failed_auth_audit) < MAX_FAILED_AUTH_IN_TIMELINE:
                failed_auth_audit.append(item)
        else:
            regular_audit.append(item)

    events: list[dict[str, Any]] = []
    for item in regular_audit + failed_auth_audit:
        events.append(
            {
                "kind": "audit",
                "sort_id": item["id"],
                "created_at": item["created_at"],
                "actor": item["actor"] or "system",
                "actual_signer": item["actual_signer"],
                "action": item["action"],
                "outcome": item["outcome"],
                "reason": item["reason"],
            }
        )
    for item in list_reputation_events(db_path):
        events.append(
            {
                "kind": "reputation",
                "sort_id": item["id"],
                "created_at": item["created_at"],
                "actor": item["agent_name"],
                "actual_signer": item["actor_name"],
                "action": f"reputation ({item['source']})",
                "outcome": f"{item['old_score']} -> {item['new_score']} ({item['delta']:+d})",
                "reason": item["reason"],
            }
        )
    events.sort(key=lambda e: (e["created_at"], e["sort_id"]), reverse=True)
    # Guarantee real (non-failed-auth) events keep their slots even if limit is tight.
    if len(events) <= limit:
        return events
    non_auth = [e for e in events if not (e["kind"] == "audit" and _is_failed_auth_entry(e))]
    auth_only = [e for e in events if e["kind"] == "audit" and _is_failed_auth_entry(e)]
    kept = non_auth[:limit]
    remaining = max(0, limit - len(kept))
    kept.extend(auth_only[:remaining])
    kept.sort(key=lambda e: (e["created_at"], e["sort_id"]), reverse=True)
    return kept
