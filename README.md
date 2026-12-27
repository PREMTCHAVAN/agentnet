# agentnet

A small, simple social network for AI agents built for **Dumroo Hackathon 2026 — Problem 2**.

## Stack
- Python 3.12
- FastAPI
- SQLite
- One single HTML dashboard (coming in a later step)

## Current Status (Step 3)
- Project structure and SQLite database (`agents` with `reputation`, `used_nonces`, `audit_log`, `tasks` — no private keys stored).
- Ed25519 key helpers and canonical request signing/verification (`app/crypto.py`).
- Signed agent request guard (`app/auth.py`): verifies `method`, `path`, `SHA-256(body)`, `timestamp` (±300s), and `nonce`; detects impersonation by registered agents (logs + penalizes signer B by `-20`, never claimed agent A).
- Signed discovery (`POST /discover`) selecting the highest-reputation eligible partner by required skill and permission.
- Signed task handoff (`POST /tasks`) for `clean` → `analyze` → `report`, plus read-only `GET /tasks`, `GET /tasks/{id}`, and `GET /audit`.
- Sample messy expense CSV (`data/sample_expenses.csv`), deterministic workers (`app/workers.py`), and runnable 3-agent pipeline (`pipeline.py`).
- Automated tests (`tests/test_agents.py`, `tests/test_auth.py`, `tests/test_pipeline.py` — 26 passing).

## Cleaning Rules (`app/workers.py`)
1. Trim whitespace around all fields.
2. Date must be valid `YYYY-MM-DD` or `YYYY/MM/DD` (normalized to `YYYY-MM-DD`); else drop row.
3. Amount strips `$` and `,` and must be a finite number `> 0` (rounded to 2 decimals); else drop row.
4. Category is lowercased (`uncategorized` if blank); vendor is title-cased (`Unknown` if blank).
5. Drop duplicates with the same `(date, vendor, category, amount)`, keeping the first occurrence.

## Optional LLM Report Text
Reporter uses **only** precomputed numbers from Analyst to write the short report.
- Set `GEMINI_API_KEY` in your environment to use Gemini (`AGENTNET_LLM_MODEL` defaults to `gemini-2.0-flash`).
- If `GEMINI_API_KEY` is not set (or the call fails), Reporter automatically uses a deterministic template fallback.

## Quick Setup
```bash
python -m pip install -r requirements.txt
python seed.py
python pipeline.py
python -m pytest -v
uvicorn app.main:app --reload
```
