# AI Log

Truthful log of how AI was used during AgentNet, including mistakes and changes.

## Step 0 — Project Rules Setup (2026-12-27)
- **What AI was used for:** Reading the problem statement PDF, saving project rules to `AGENTS.md`, and creating this `AI_LOG.md`.
- **What AI got wrong:** Nothing yet (no application code written yet).
- **What was changed or rejected:** None yet.
- **Weaknesses / unfinished:** Everything in the app is still pending — next step is agreeing on the plan before writing any code.

## Step 1 — Project Structure, Database & Agent Registration (2026-12-27)
- **What AI was used for:** Creating `.gitignore`, `requirements.txt`, `app/crypto.py`, `app/db.py`, `app/main.py`, `seed.py`, and `tests/test_agents.py`; installing `fastapi` and `uvicorn`; running `pytest` (8 passed) and `seed.py` (twice to confirm idempotency).
- **What AI got wrong / friction hit:**
  - First `pip install fastapi uvicorn` ran inside the offline sandbox and failed to reach PyPI; had to retry with network access enabled.
  - The newly installed `fastapi 0.169.0` / `starlette 1.11.2` prints a deprecation warning about `TestClient` using `httpx` instead of `httpx2` (tests still pass).
- **What was changed or rejected:**
  - Kept the `agents` table strictly to Step 1 fields (`id`, `name`, `owner`, `skills`, `permissions`, `public_key`, `created_at`) — deferred `reputation` and `is_stopped` until their own steps.
  - Added `extra="forbid"` on `AgentCreate` so any request that includes `private_key` (or extra unknown fields) is rejected with HTTP 422.
  - Chose canonical base64 raw 32-byte Ed25519 public keys instead of multiline PEM for cleaner JSON and reliable `UNIQUE` checks.
- **Weaknesses / unfinished:**
  - We started Step 1 code before agreeing on a written end-to-end plan for the remaining steps (discovery, 3-agent task, reputation, attacks, dashboard).
  - Registration does not yet require proof-of-possession (signing a challenge with the private key) or verify `owner` identity, so a caller can still register someone else's public key under a new name (though they cannot forge signatures from it once auth is added).
  - `seed.py` puts all 3 demo private keys into one local `keys/` folder (gitignored). In real life, each owner would hold their own private key separately.
  - If `agentnet.db` is deleted while `keys/*.pem` still exists, re-running `seed.py` overwrites those `.pem` files with new keypairs.
  - Signature verification, discovery, 3-agent teamwork, reputation, human stop button, dashboard, and the 3 runnable attacks are not built yet.

## Step 2 — Signed Requests, Replay Protection & Impersonation Defense (2026-12-27)
- **What AI was used for:** Adding Ed25519 canonical request signing/verification (`app/crypto.py`), SQLite `reputation` column + `used_nonces` + `audit_log` tables with safe migration (`app/db.py`), FastAPI `verify_agent_request` dependency (`app/auth.py`), `POST /agent/ping` and `GET /audit` (`app/main.py`), and 10 new tests in `tests/test_auth.py` (18 total passing).
- **What AI got wrong / friction hit:**
  - During Step 1's Git push, `git commit` failed in the sandbox due to `.git/index.lock` permission denied and had to be rerun outside the sandbox; also took extra turns because it was the initial repo setup.
- **What was changed or rejected:**
  - Checked the nonce *after* verifying the signature so an attacker sending forged signatures cannot poison a legitimate agent's future nonces.
  - Penalized only when the bad signature matches another *registered* agent B (B loses 20 reputation, A is never penalized). Random/corrupted signatures never penalize A (prevents griefing).
  - Used a `PRAGMA table_info` + `ALTER TABLE` migration in `init_db()` so an existing Step 1 `agentnet.db` upgrades cleanly without losing data.
- **Weaknesses / unfinished:**
  - Checking invalid signatures against all other registered agents is `O(N)` — fine for a small demo, slow at very large scale.
  - `used_nonces` rows are never pruned after the 300s timestamp window expires, so the table grows over time.
  - Signature covers `request.url.path` without query string yet (needs updating if signed GET endpoints later use query parameters).
  - No rate limiting on failed auth requests yet, so an unregistered attacker can still add `rejected` rows to `audit_log`.
  - A standalone runnable Attack #1 script for judges is not added yet (currently covered by pytest). Discovery, 3-agent teamwork, fake-review defense, bad-work defense, stop button, and dashboard are still pending.
