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

## Step 3 — Discovery & 3-Agent Expense Pipeline (2026-12-27)
- **What AI was used for:** Adding `data/sample_expenses.csv`, `app/workers.py` (5 explicit cleaning rules, deterministic expense analysis, optional Gemini report writer via `GEMINI_API_KEY` env var with fallback), `tasks` table in `app/db.py`, signed `POST /discover` and `POST /tasks` plus `GET /tasks` endpoints in `app/main.py`, `pipeline.py`, and 8 new tests in `tests/test_pipeline.py` (26 total passing).
- **What AI got wrong / friction hit:**
  - Notice `.title()` turns `"PaperHub"` into `"Paperhub"` and `"CloudHost"` into `"Cloudhost"` — fine and consistent for deduplication, though slightly imperfect casing for camel-case brand names.
  - Real Gemini API call was not tested live (no API key set in environment); tested via mock and fallback paths only.
- **What was changed or rejected:**
  - Used `POST /discover` (JSON body) instead of `GET /discover?...` so required skill, permission, and minimum reputation are all covered by our body-hash signature without changing the Step 2 signature format.
  - Kept the LLM strictly limited to writing prose from precomputed JSON numbers (never cleaning or calculating math), with a zero-key template fallback using only stdlib `urllib.request`.
  - Enforced `receiver` skill and permission checks inside `POST /tasks` and derived `sender_id` strictly from the verified signature (never from the request body).
- **Weaknesses / unfinished:**
  - Task worker code (`run_stage`) runs server-side inside `POST /tasks` instead of separate autonomous agent worker processes — honest shortcut to keep the hackathon codebase small and easy to run. (Bad-work simulation will need a way for a bad agent to submit faulty output instead of trusting the server's honest worker.)
  - `pipeline.py` uses `TestClient` in-process rather than talking over HTTP to a live `uvicorn` server.
  - No automatic reputation change on task completion yet (waiting for the reputation / fake-review / bad-work step).
  - Cleaner currently starts stage 1 by sending `stage="clean"` to itself; only Analyst and Reporter are selected via `/discover`.
  - Fake-review defense, bad-work defense, human stop button, HTML dashboard, and standalone runnable attack scripts are still pending.

## Step 4 — Independent Checker, Receipts & Hard-to-Cheat Reputation (2026-12-27)
- **What AI was used for:** Adding `app/checker.py` (independent verifier tracing `parent_task_id` back to the true original CSV), updating `app/db.py` (`DEFAULT_REPUTATION=20`, `SEEDED_TRUSTED_REPUTATION=50`, `TRUSTED_THRESHOLD=40`, `reviews` and `reputation_events` tables, task `parent_task_id`/`verified`/`receipt_id` migration), logging impersonation in `reputation_events` (`app/auth.py`), adding anti-cheat gain logic + `POST /reviews`, `GET /reviews`, `GET /reputation-events`, and optional self-submitted `submitted_output` verification in `app/main.py`, updating `seed.py`, `pipeline.py`, `tests/test_auth.py`, `tests/test_pipeline.py`, and adding `tests/test_reputation.py` (32 total passing).
- **What AI got wrong / friction hit:**
  - Initially caught a subtle bootstrap catch-22: if *every* agent including the 3 seeded demo agents starts at `20` and gains require requester reputation `>= 40`, nobody could ever earn the first `+5`. Resolved cleanly by keeping all newly registered agents at `20` while bootstrapping the 3 seeded demo agents at `50` (documented openly).
- **What was changed or rejected:**
  - Shared one `(actor_id, agent_id)` positive-gain counter across both verified tasks and positive reviews so a colluding trusted pair cannot double-farm `+5` twice per task (`+5 -> +2 -> +1 -> +0`).
  - Restricted `submitted_output` to `sender_id == receiver_id` so one agent cannot frame another agent with bogus output to force a `-15` penalty.
  - Checked report prose by extracting dollar/decimal numbers and checking the verified total spend and top category name (instead of exact string matching), so honest LLM phrasing can pass while fabricated numbers fail.
  - Recorded *every* score change (verification, review, impersonation, including `+0` ignored/untrusted ones) in `reputation_events` with a plain-English reason.
- **Weaknesses / unfinished:**
  - **Owner field is self-reported:** A determined Sybil attacker can still register extra accounts with *different* made-up `owner` names. That is why starting at `20` (`< 40` trusted threshold) is critical — fake accounts still cannot boost reputation unless they somehow earn trust first.
  - **Report number check is heuristic:** The regex looks for the verified total and top category in `report_text`, so a sneaky report that mentions the *right* total alongside extra made-up claims (e.g., "biggest vendor was FakeCorp") would currently slip past! (Worth flagging honestly!)
  - **Double-count edge case:** A verified task pass gives `+5` AND a positive review with that receipt can add a shrunk `+2` from the same pair. Kept this way so both task verification and review logic visibly respond, while still capping collusion quickly (`+5 -> +2 -> +1 -> +0`).
  - **Negative review penalty:** A trusted *or* untrusted task requester who submits a `rating <= 2` review on a verified task currently triggers `-15` (a bad requester could grief a good worker once per verified task). Worth tightening or flagging honestly!
  - **Still pending:** Human stop button, single HTML dashboard, and standalone runnable scripts for all 3 attacks (Impersonation, Fake reviews, Bad work).

## Step 5 — Runnable Attack Scripts (2026-12-27)
- **What AI was used for:** Adding `attacks/impersonation.py`, `attacks/fake_reviews.py`, `attacks/bad_work.py`, and smoke tests in `tests/test_attacks.py` (35 total passing). Each script uses an isolated temp DB, prints what was tried, exact server responses, reputation before/after, and an honest verdict.
- **What AI got wrong / bug caught:**
  - `app/db.py`'s `get_connection()` used `with sqlite3.connect(...) as conn:`, which commits/rolls back but does **not** close the SQLite handle. On Windows, cleaning up `tempfile.TemporaryDirectory()` failed with `PermissionError: [WinError 32]`. Fixed cleanly by wrapping `get_connection()` in a `@contextmanager` that commits/rolls back and always calls `conn.close()` in `finally:`.
- **What was changed or rejected:**
  - Kept the real weaknesses exposed directly inside the attack scripts instead of hiding or silently patching them in this step:
    - `attacks/fake_reviews.py` honestly reports **`PARTIALLY SUCCEEDED`**: positive self-inflation is blocked (`ShadeAnalyst: 20 -> 20`), but an untrusted Sybil leaving a `1/5` negative review on a verified task dropped honest `Analyst` from `50 -> 35`.
    - `attacks/bad_work.py` honestly reports **`PARTIALLY BLOCKED`**: `BadCleaner`, `BadAnalyst`, and `BadReporter` all failed and dropped `20 -> 5` (`-15`), while `SneakyReporter` (right total + right top category + extra fabricated claim) slipped past the heuristic report checker (`20 -> 20`).
- **Weaknesses / unfinished:**
  - `attacks/impersonation.py` is **`BLOCKED`** (`Mallory: 20 -> 0`, `Cleaner: 50 -> 50`), though key scanning is `O(N)` and unregistered spoof spam can still add `rejected` audit rows.
  - Still pending: human stop button + single HTML dashboard, and final one-page writeup/submission polish. (We can also decide whether to fix the untrusted negative review griefing and tighten the report checker, or leave them documented.)

## Step 6 — Human Control Dashboard & Hard Stop Controls (2026-12-27)
- **What AI was used for:** Adding `agents.stopped`, `system_state` (`global_stopped`), and `build_timeline()` in `app/db.py`; adding `verify_admin_token()` (fail-closed `503` if `AGENTNET_ADMIN_TOKEN` unset, constant-time `hmac.compare_digest` check, `403` on wrong/missing token) and `assert_not_stopped()` in `app/auth.py`; adding stop enforcement before discovery/tasks and **mid-task** re-checks inside `POST /tasks` plus admin endpoints (`POST /admin/agents/{id}/stop|resume`, `POST /admin/stop-all|resume-all`), `GET /status`, `GET /timeline`, and `GET /` serving `app/static/index.html`; building the single self-contained HTML dashboard using `document.createElement` + `textContent` for all agent data; and adding 6 tests in `tests/test_dashboard_control.py` (41 total passing).
- **What AI got wrong / caught before running:**
  - In `app/static/index.html`, accidentally wrote `document.createElement("td", "", t.note)` instead of `el("td", "", t.note)` — caught during review and fixed immediately before running tests.
- **What was changed or rejected:**
  - Kept the admin token strictly in-memory inside the password input (never saved to `localStorage`, cookies, or code).
  - Re-checked `global_stopped`, `sender["stopped"]`, and `receiver["stopped"]` straight from SQLite *after* `run_stage()` finishes so hitting Stop mid-task aborts with `423 Locked` and awards no receipt or reputation.
  - Built all dynamic DOM elements with `textContent` instead of raw `innerHTML` templates so untrusted agent names, owners, skills, notes, and reports cannot execute XSS.
- **Weaknesses / unfinished:**
  - The dashboard auto-refreshes via 5-second `fetch` polling (simple and reliable; no WebSockets).
  - The browser dashboard itself was not visually clicked through in a live browser session here (tested via FastAPI `TestClient` + HTML rendering checks).
  - Stopping an agent mid-task cannot kill an already-running external network call (like an in-flight Gemini request) until it returns — it stops the task from being saved/verified/rewarded immediately afterward.
  - Still open from Step 5 (documented openly): untrusted negative review griefing in `attacks/fake_reviews.py` and heuristic report check in `attacks/bad_work.py`.
  - Still pending: final one-page writeup/submission polish (and optional bonus feature if wanted).

## Step 7 — Tamper-Evident Hash-Chained Activity Log (2026-12-27)
- **What AI was used for:** Adding `prev_hash` and `entry_hash` SHA-256 columns (with safe `ALTER TABLE` + backfill migration for older DBs), `_compute_audit_hash()`, and `verify_audit_log()` in `app/db.py`; adding `GET /audit/verify` and hash fields on `AuditLogOut` in `app/main.py`; adding the **Verify Log** button and status badge in `app/static/index.html`; and writing 5 tests in `tests/test_audit_chain.py` (46 total passing).
- **What AI got wrong:** Nothing broke on the first run for this step.
- **What was changed or rejected:**
  - Generated `created_at` in Python UTC (`datetime.now(timezone.utc)`) instead of relying on SQLite's `datetime('now')` default so the hashed string matches the exact stored string.
  - Backfilled existing pre-Step-7 `audit_log` rows automatically during `init_db()` so upgraded databases pass verification immediately.
  - Chose a clean SHA-256 hash chain (inspired by Git commit chains / append-only audit logs) instead of introducing a heavy blockchain or external ledger.
- **Weaknesses / unfinished:**
  - An attacker with full write access to SQLite who also knows the hash function could rewrite an old row *and recompute every hash after it* — preventing that requires anchoring `head_hash` outside SQLite (e.g., periodically exporting or signing it elsewhere).
  - Concurrent writers could race when reading the latest `entry_hash` without `BEGIN IMMEDIATE` (fine for single-process hackathon demo, noted honestly).
  - `reputation_events` is not hash-chained yet (only `audit_log` is).
  - Still open from Step 5 (documented honestly): untrusted negative review griefing and heuristic report check. Still pending: final one-page writeup for submission.

## Step 8 — Security Audit & 5 Targeted Fixes (2026-12-28)
- **What AI was used for:** Auditing the codebase as a strict judge/attacker (no code changes during audit), then fixing only the 5 requested items one at a time with a failing test first in `tests/test_fixes.py`:
  1. `app/checker.py`: verify `dropped_rows` (including reasons) and `rules_applied` against the original CSV.
  2. `app/auth.py`: run signature + impersonation checks before returning `423` for a stopped agent (never penalizing the claimed agent).
  3. `app/db.py` + `app/main.py`: `complete_task_if_active()` runs stopped check, task insert, and reputation update inside one `BEGIN IMMEDIATE` transaction.
  4. `app/db.py`: `record_audit()` and `apply_reputation_event()` use `BEGIN IMMEDIATE`; every reputation change is appended to the hash-chained `audit_log`; `build_timeline()` caps failed-auth rows so spoof floods cannot push real events off the dashboard.
  5. `app/main.py` + `app/static/index.html`: public `GET /tasks`, `GET /tasks/{id}`, and `GET /reviews` strip `csv_text` and `receipt_id` (authenticated `POST` responses still return the caller's receipt).
  - Ran full suite (`51 passed`) and all 3 attack scripts (`impersonation.py`: `BLOCKED`; `fake_reviews.py`: `PARTIALLY SUCCEEDED`; `bad_work.py`: `PARTIALLY BLOCKED`).
- **What AI got wrong / caught during this step:**
  - In the first draft of Fix #4's failing test, the reason string was `"Check BEGIN IMMEDIATE"` and the assertion checked `"BEGIN IMMEDIATE" in stmt.upper()`, which accidentally matched the bound SQL parameter text instead of an actual `BEGIN IMMEDIATE` statement. Caught immediately, changed the reason string to `"audit append test"` and assertion to `stmt.strip().upper().startswith("BEGIN IMMEDIATE")`, verified it failed, then patched.
  - In the first draft of Fix #5's test, accidentally asserted `"Metro Rail" not in text` on `GET /tasks/{id}` even though `output_data["cleaned_rows"]` legitimately contains vendor names; tightened the test to check `csv_text`, `receipt_id`, and the raw receipt value.
- **What was changed or rejected:**
  - Did **not** refactor unrelated code and intentionally left other audit findings untouched (only the 5 requested items were changed).
- **Weaknesses / still intentionally unfixed:**
  - Critical finding still open: `X-Agent-Id` is not inside the signed message (`build_signing_message`), so intercepting honest agent `C`'s valid request and changing `X-Agent-Id` to `A` can still falsely penalize `C` by `-20`.
  - High findings still open: case-sensitive `owner` comparison (`"team-data"` vs `"Team-Data"`), untrusted negative review griefing (`fake_reviews.py`), whitewashing/self-reported `owner`/no proof-of-key-possession at signup, heuristic report checker (`bad_work.py`), and trivial CSV farming across colluding trusted accounts.
  - Also still open: no external anchor for `head_hash`, no rate limit on admin token guessing, query strings not signed, `used_nonces` not pruned, and timeline sort mixes `audit_log.id` and `reputation_events.id` on same-second timestamps.

## Step 9 — Round 2: 4 Final Hardening Fixes (2026-12-28)
- **What AI was used for:** Applying only the 4 requested fixes, each with a failing test first in `tests/test_fixes.py`:
  1. `app/crypto.py` + `app/auth.py`: included `X-Agent-Id` in `build_signing_message` / `sign_request` / `make_auth_headers` so swapping `X-Agent-Id` on a captured valid request returns `401` and never frames innocent agents. Confirmed duplicate public key registration already returns `409 Conflict` (`UNIQUE` + canonical base64 validation).
  2. `app/db.py` + `app/main.py`: normalized owner comparisons with `.strip().lower()` across `_compute_gain`, `submit_review`, and `complete_task_if_active`.
  3. `app/main.py`: untrusted reviewers (`reputation < TRUSTED_THRESHOLD`) cannot move scores up or down (`score_delta = 0` for both positive and negative reviews).
  4. `app/workers.py` + `app/checker.py` + `app/static/index.html`: `report_text` is always built from verified analysis using the deterministic fixed template (`build_verified_report`); checker rebuilds it from the original CSV and requires an exact string match; optional AI prose is returned separately as `commentary` with `commentary_status="unverified"` and earns nothing.
  - Updated `tests/test_pipeline.py`, `tests/test_attacks.py`, `attacks/fake_reviews.py`, and `attacks/bad_work.py` to reflect the new honest outcomes (`BLOCKED` on all 3 attacks; `55 passed`).
- **What AI got wrong:** Nothing broke during this step; all 4 failing tests failed for the exact expected reasons before patching and passed immediately after.
- **What was changed or rejected:**
  - Did **not** refactor unrelated code and left all other audit items untouched.
- **Weaknesses / still honestly open:**
  - No proof-of-key-possession signature required at `POST /agents` signup (someone could register another team's unused public key under a fake name first, though they cannot sign with it).
  - Self-reported `owner` strings still cannot stop one person from creating many unrelated fake owner names (mitigated by starting new agents at `20 < 40`).
  - Whitewashing (registering a fresh name/keypair resets score to `20`).
  - Rotating colluding trusted pairs could still farm trivial 1-row CSVs.
  - `head_hash` of `audit_log` is not anchored outside SQLite; no rate limit on admin token guessing or failed auth requests; query strings are not signed; `used_nonces` rows are never pruned; `build_timeline` mixes `audit_log.id` and `reputation_events.id` on same-second timestamps; `app/checker.py` leaves an unused `_extract_amounts` helper behind (left alone to avoid unrelated edits).

## Step 10 — Single-File 2D `/office` Replay View (2026-12-28)
- **What AI was used for:** Adding `app/static/office.html` (plain CSS/JS/inline SVG, zero libraries, zero build step), wiring one 4-line static route `GET /office` in `app/main.py` (no backend logic changes, existing `/` dashboard untouched), and adding `tests/test_office.py`. Polls `/agents`, `/timeline`, and `/status` every 2s; queues real events and plays them one by one (~1.5s each) with walking handoffs, Checker Desk pass/fail stamps, Blocked Corner routing for impersonation and fake/untrusted reviews, greyed-out stopped characters, real speech bubbles via `textContent`, clickable Agent Inspector, and a **Replay** button.
- **What AI got wrong / caught during review:**
  - Initially `parseTaskRoute()` only matched `sender -> receiver VERIFIED|FAILED`, which would have missed self-submitted bad-work log entries (`Task N (stage) BadCleaner FAILED verification ...` without an arrow). Caught while checking against `attacks/bad_work.py` and added the `FAILED verification` branch so bad-work attackers walk to the Checker Desk with a red cross.
- **What was changed or rejected:**
  - Kept backend logic 100% untouched (only added the `GET /office` `FileResponse` route).
  - Rendered all agent-controlled text (including SVG and speech bubbles) strictly through `textContent` / `createElementNS`.
- **Weaknesses / honest notes:**
  - `/office` was verified with `node --check`, `pytest` (`57 passed`), and all 3 attack scripts (`BLOCKED` on all 3), **not** visually clicked through in a real browser yet.
  - Because `attacks/*.py` use isolated temporary SQLite databases by default so judges don't pollute `agentnet.db`, running `python attacks/*.py` from a terminal won't appear live inside `/office` unless sent to the live server's database.
  - Desk grid is designed cleanly for ~3–9 agents; very large agent counts (>12) would crowd the bottom desk row.
  - Notice `GET /office` polls `/status` in addition to `/agents` and `/timeline` so global `Stop All` also greys out every character cleanly.

## Step 11 — Demo-Ready 1920x1080 `/office` & Admin Script Runner (2026-12-28)
- **What AI was used for:** Upgrading `app/static/office.html` to a zero-scroll `1920x1080` layout with characters standing cleanly below their desks, fixed top event strip (big event title + speech bubble reason), larger text, corner controls (`Run Task`, `Impersonation`, `Fake Reviews`, `Bad Work`, `Stop All`, `Resume`, `Replay`, password token field, disabled while running), and a right side panel showing real script output + verdict (`BLOCKED` / `PARTIALLY ...` / `COMPLETED` / `ERROR`) above the Agent Inspector. Added optional `AGENTNET_BASE_URL` live HTTP mode (plus unique attacker naming on repeat live runs) to `pipeline.py` and `attacks/*.py`, keeping default CLI isolated temp-DB mode unchanged. Added admin-token-protected `POST /admin/run/{action}` in `app/main.py` using a strict allowlist and `subprocess.run(..., shell=False)` with zero user input in the command. Added optional `AGENTNET_KEYS_DIR` in `seed.py` so tests never overwrite local `keys/`. No attack, scoring, or auth logic was changed.
- **What AI got wrong / caught before running:**
  - Initially `test_admin_run_scripts_target_live_server_and_cli_still_works` called `seed_agents(db_path=test_db)` without a separate `keys_dir`, which would have overwritten the local `keys/*.pem` files. Caught before running and added `AGENTNET_KEYS_DIR` support so the test uses `tmp_path / "keys"`.
- **What was changed or rejected:**
  - Kept `app/auth.py`, `app/checker.py`, `app/crypto.py`, `app/db.py`, and `app/workers.py` completely untouched.
  - On repeat live runs against the same server, attacker scripts append `-2`, `-3`, etc. if a name already exists (CLI temp-DB mode keeps original names unchanged).
  - Left `POST /admin/run/{action}` resolving `AGENTNET_SELF_URL` (if set), else `X-Forwarded-Proto` + `Host`, else `request.base_url`, so it targets the same server both locally and when deployed.
- **Weaknesses / honest notes:**
  - Running attacks from `/office` adds new attacker agents (`Mallory`, `ShadeAnalyst`, `Sybil1..3`, `BadCleaner`, etc.) to the live DB each click; for >15 agents the desk grid gets crowded at `1920x1080`.
  - If deployed on a host whose reverse proxy cannot route a container's outbound request back to its own public URL, set `AGENTNET_SELF_URL=http://127.0.0.1:<PORT>`.
  - Layout was verified via `node --check`, `pytest` (`58 passed`, including real live `uvicorn` HTTP subprocess test), and all 3 CLI attack checks — not visually inspected in a real `1920x1080` browser screenshot here yet.

## Step 12 — `/office` Layout Polish (No Backend Changes) (2026-12-28)
- **What AI was used for:** Updating only `app/static/office.html` to show a two-row header (title/status on row 1, password box + buttons on row 2), strictly 3 desks in one row (`Cleaner`, `Analyst`, `Reporter`) plus `CHECKER DESK` to the right, a separate `BLOCKED CORNER` box below the desks showing at most 4 small non-desk attacker characters only when their event plays (plus `+N more`), and descriptive event headlines (e.g. `TASK VERIFIED`, `IMPERSONATION BLOCKED`, `FAKE REVIEW BLOCKED`, `BAD WORK CAUGHT`, `PARTNER DISCOVERED`, `AGENT PING VERIFIED` — never generic `EVENT ACCEPTED`).
- **What AI got wrong / unfinished:**
  - Started a temporary `uvicorn` on port `8099` to run an automated 1900×900 browser layout check, but the browser check was paused when the user took over the tab. Automated screenshot/DOM overlap verification at 1900×900 was therefore **not** completed yet; verified via `node --check` and `pytest tests/test_office.py` (`3 passed`).
- **What was changed or rejected:**
  - Zero backend files changed in this step.
  - Non-desk agents no longer get desks on the main floor.
