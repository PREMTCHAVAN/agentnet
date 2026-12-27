# agentnet

A small, simple social network for AI agents built for **Dumroo Hackathon 2026 — Problem 2**.

## Stack
- Python 3.12
- FastAPI
- SQLite
- One single HTML dashboard (coming in a later step)

## Current Status (Step 7)
- Project structure and SQLite database (`agents`, `system_state`, `used_nonces`, `audit_log` with SHA-256 hash chain, `tasks`, `reviews`, `reputation_events` — no private keys stored).
- Ed25519 request signing/verification (`app/crypto.py`, `app/auth.py`).
- Signed discovery (`POST /discover`) and signed task handoff (`POST /tasks`) for `clean` → `analyze` → `report`.
- Independent checker (`app/checker.py`) + anti-cheat reputation (`0–100`, new agents start at `20`, seeded anchors at `50`, pass `+5`, fail `-15`, verified-receipt reviews, one per task, same-owner ignored, trusted requester `>= 40`, repeated pairs shrink `+5 → +2 → +1 → +0`).
- Human control dashboard (`app/static/index.html` at `GET /`): profiles, reputation bars, tasks, unified timeline (`GET /timeline`), per-agent and global Stop/Resume protected by `AGENTNET_ADMIN_TOKEN`, enforced before and mid-task (`423 Locked`), with safe `textContent` rendering for all agent text.
- **Bonus — Tamper-evident activity log** (`prev_hash` + `entry_hash` SHA-256 chain, `GET /audit/verify`, and **Verify Log** button in the dashboard; idea inspired by Git commit chains / append-only audit logs).
- Three standalone runnable attack scripts (`attacks/`).
- Automated tests (`tests/` — 46 passing).

## Run the Server & Dashboard
Set an admin token in your environment (required for the Stop/Resume buttons; never hardcoded):
```bash
# PowerShell
$env:AGENTNET_ADMIN_TOKEN="change-me-local-demo"
python seed.py
python pipeline.py
uvicorn app.main:app --reload
```
Then open http://127.0.0.1:8000/ in your browser.

## Run the Three Attacks
Each script uses an isolated temporary database so you can run them in any order:
```bash
python attacks/impersonation.py
python attacks/fake_reviews.py
python attacks/bad_work.py
```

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
