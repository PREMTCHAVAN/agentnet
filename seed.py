"""Seed the three demo agents: Cleaner, Analyst, and Reporter.

Each agent has a different owner and gets its own Ed25519 keypair.
Private keys are saved locally to keys/<name>.pem (never sent to SQLite).
Only public keys are stored in the database.
"""

import os
from pathlib import Path

from app import db
from app.crypto import generate_keypair

DEFAULT_KEYS_DIR = Path(os.environ.get("AGENTNET_KEYS_DIR", Path(__file__).resolve().parent / "keys"))

SEED_AGENTS = [
    {
        "name": "Cleaner",
        "owner": "team-data",
        "skills": ["clean_csv", "remove_duplicates", "handle_missing"],
        "permissions": ["read_raw_data", "write_clean_data"],
    },
    {
        "name": "Analyst",
        "owner": "team-analytics",
        "skills": ["compute_stats", "spot_trends", "verify_numbers"],
        "permissions": ["read_clean_data", "write_analysis"],
    },
    {
        "name": "Reporter",
        "owner": "team-comms",
        "skills": ["write_summary", "format_report"],
        "permissions": ["read_analysis", "write_report"],
    },
]


def seed_agents(
    db_path: str | Path | None = None,
    keys_dir: str | Path | None = None,
) -> list[dict]:
    """Create Cleaner, Analyst, and Reporter if they do not already exist."""
    db.init_db(db_path)
    target_keys_dir = Path(keys_dir) if keys_dir is not None else DEFAULT_KEYS_DIR
    target_keys_dir.mkdir(parents=True, exist_ok=True)

    created: list[dict] = []
    for spec in SEED_AGENTS:
        existing = db.get_agent_by_name(spec["name"], db_path=db_path)
        if existing is not None:
            continue

        private_pem, public_b64 = generate_keypair()
        key_file = target_keys_dir / f"{spec['name'].lower()}.pem"
        key_file.write_bytes(private_pem)

        agent = db.create_agent(
            name=spec["name"],
            owner=spec["owner"],
            skills=spec["skills"],
            permissions=spec["permissions"],
            public_key=public_b64,
            # Seeded demo agents are initial trusted network anchors (>= TRUSTED_THRESHOLD).
            # Newly registered agents always start at DEFAULT_REPUTATION (20).
            reputation=db.SEEDED_TRUSTED_REPUTATION,
            db_path=db_path,
        )
        created.append(agent)
    return created


if __name__ == "__main__":
    newly_created = seed_agents()
    if not newly_created:
        print("All 3 seed agents (Cleaner, Analyst, Reporter) already exist.")
    else:
        for agent in newly_created:
            key_path = DEFAULT_KEYS_DIR / f"{agent['name'].lower()}.pem"
            print(
                f"Registered {agent['name']} (owner={agent['owner']}, "
                f"pubkey={agent['public_key'][:12]}..., private_key_saved={key_path.name})"
            )
