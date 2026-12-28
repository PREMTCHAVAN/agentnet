"""FastAPI server for AgentNet — full backend + single HTML dashboard."""

import os
import re
import sqlite3
import subprocess
import sys
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app import db
from app.auth import assert_not_stopped, verify_admin_token, verify_agent_request
from app.checker import verify_stage_output
from app.crypto import validate_public_key
from app.workers import STAGE_REQUIREMENTS, run_stage

DASHBOARD_PATH = Path(__file__).resolve().parent / "static" / "index.html"
OFFICE_PATH = Path(__file__).resolve().parent / "static" / "office.html"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_SCRIPTS: dict[str, Path] = {
    "task": PROJECT_ROOT / "pipeline.py",
    "impersonation": PROJECT_ROOT / "attacks" / "impersonation.py",
    "fake_reviews": PROJECT_ROOT / "attacks" / "fake_reviews.py",
    "bad_work": PROJECT_ROOT / "attacks" / "bad_work.py",
}


def _clean_tags(values: list[str], field_name: str, require_non_empty: bool = False) -> list[str]:
    """Strip whitespace, reject blank entries, and drop duplicates preserving order."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in values:
        text = item.strip()
        if not text:
            raise ValueError(f"{field_name} cannot contain empty strings")
        if text not in seen:
            seen.add(text)
            cleaned.append(text)
    if require_non_empty and not cleaned:
        raise ValueError(f"{field_name} must contain at least one item")
    return cleaned


def _compute_gain(actor: dict[str, Any], target: dict[str, Any], base_gain: int = db.PASS_GAIN) -> tuple[int, str]:
    """Compute allowed reputation gain and explain why.

    Anti-cheat rules:
    - Same-owner gains are ignored (delta = 0).
    - Requester must already be trusted (reputation >= TRUSTED_THRESHOLD).
    - Repeated gains from the same actor -> target shrink: base // (2 ** prior_gains).
    """
    if actor["owner"].strip().lower() == target["owner"].strip().lower():
        return 0, f"Same-owner gain ignored ({actor['owner']} -> {target['owner']})."
    if actor["reputation"] < db.TRUSTED_THRESHOLD:
        return (
            0,
            f"Requester {actor['name']} is not yet trusted "
            f"(reputation {actor['reputation']} < {db.TRUSTED_THRESHOLD}); gain is +0.",
        )
    prior_gains = db.count_positive_gains_for_pair(actor["id"], target["id"])
    delta = base_gain // (2 ** prior_gains)
    if prior_gains == 0:
        return delta, f"Trusted requester {actor['name']} ({actor['reputation']}) -> first verified gain (+{delta})."
    return (
        delta,
        f"Trusted requester {actor['name']} ({actor['reputation']}) -> repeated pair #{prior_gains + 1}, "
        f"gain shrunk to +{delta}.",
    )


def _find_original_csv(stage: str, payload: dict[str, Any], parent_task_id: int | None) -> str:
    """Walk parent_task_id back to the root 'clean' task to fetch the true original CSV."""
    if stage == "clean":
        csv_text = payload.get("csv_text", "")
        if not csv_text or not str(csv_text).strip():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="csv_text cannot be empty.")
        return str(csv_text)

    if parent_task_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Stage '{stage}' requires parent_task_id so the checker can verify against the original CSV.",
        )

    current_id: int | None = parent_task_id
    visited: set[int] = set()
    while current_id is not None:
        if current_id in visited:
            break
        visited.add(current_id)
        task = db.get_task_by_id(current_id)
        if task is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Parent task {current_id} not found.",
            )
        if task["stage"] == "clean":
            csv_text = task["input_data"].get("csv_text", "")
            if not csv_text:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Root clean task is missing original csv_text.",
                )
            return str(csv_text)
        current_id = task["parent_task_id"]

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Could not trace parent_task_id back to a root 'clean' task with the original CSV.",
    )


class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=60)
    owner: str = Field(..., min_length=1, max_length=60)
    skills: list[str]
    permissions: list[str] = Field(default_factory=list)
    public_key: str

    @field_validator("name", "owner")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("value cannot be blank")
        return text

    @field_validator("skills")
    @classmethod
    def validate_skills(cls, value: list[str]) -> list[str]:
        return _clean_tags(value, "skills", require_non_empty=True)

    @field_validator("permissions")
    @classmethod
    def validate_permissions(cls, value: list[str]) -> list[str]:
        return _clean_tags(value, "permissions", require_non_empty=False)


class AgentOut(BaseModel):
    id: int
    name: str
    owner: str
    skills: list[str]
    permissions: list[str]
    public_key: str
    reputation: int
    stopped: bool
    created_at: str


class AuditLogOut(BaseModel):
    id: int
    actor: str | None
    actual_signer: str | None
    action: str
    outcome: str
    reason: str
    created_at: str
    prev_hash: str
    entry_hash: str


class AuditVerifyOut(BaseModel):
    valid: bool
    checked_entries: int
    head_hash: str
    broken_at_id: int | None
    reason: str


class ReputationEventOut(BaseModel):
    id: int
    agent_id: int
    agent_name: str
    source: str
    actor_id: int | None
    actor_name: str | None
    task_id: int | None
    delta: int
    old_score: int
    new_score: int
    reason: str
    created_at: str


class PingPayload(BaseModel):
    message: str = "ping"


class DiscoverRequest(BaseModel):
    required_skill: str = Field(..., min_length=1)
    required_permission: str | None = None
    min_reputation: int = Field(default=0, ge=0, le=100)
    exclude_self: bool = True


class DiscoverOut(BaseModel):
    selected: AgentOut
    reason: str
    candidates_considered: int


class TaskCreate(BaseModel):
    receiver_id: int
    stage: Literal["clean", "analyze", "report"]
    payload: dict[str, Any]
    parent_task_id: int | None = None
    submitted_output: dict[str, Any] | None = None


class TaskOut(BaseModel):
    id: int
    sender_id: int
    receiver_id: int
    parent_task_id: int | None
    stage: str
    input_data: dict[str, Any]
    output_data: dict[str, Any] | None
    status: str
    verified: bool
    receipt_id: str | None
    note: str
    created_at: str


class ReviewCreate(BaseModel):
    receipt_id: str = Field(..., min_length=1)
    rating: int = Field(..., ge=1, le=5)
    comment: str = Field(default="", max_length=300)


class ReviewOut(BaseModel):
    id: int
    task_id: int
    receipt_id: str
    reviewer_id: int
    target_id: int
    rating: int
    comment: str
    ignored: bool
    score_delta: int
    reason: str
    created_at: str


class StopReason(BaseModel):
    reason: str = Field(default="Stopped by human operator.", max_length=200)


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="AgentNet", version="0.5.0", lifespan=lifespan)


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    return FileResponse(DASHBOARD_PATH, media_type="text/html")


@app.get("/office", include_in_schema=False)
def serve_office() -> FileResponse:
    return FileResponse(OFFICE_PATH, media_type="text/html")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/status")
def network_status() -> dict[str, Any]:
    agents = db.list_agents()
    stopped_agents = [a["name"] for a in agents if a["stopped"]]
    return {
        "global_stopped": db.is_global_stopped(),
        "agent_count": len(agents),
        "stopped_agents": stopped_agents,
    }


@app.post("/agents", response_model=AgentOut, status_code=status.HTTP_201_CREATED)
def register_agent(payload: AgentCreate) -> dict:
    try:
        normalized_key = validate_public_key(payload.public_key)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    try:
        return db.create_agent(
            name=payload.name,
            owner=payload.owner,
            skills=payload.skills,
            permissions=payload.permissions,
            public_key=normalized_key,
            reputation=db.DEFAULT_REPUTATION,
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An agent with that name or public_key is already registered.",
        ) from exc


@app.get("/agents", response_model=list[AgentOut])
def list_agents() -> list[dict]:
    return db.list_agents()


@app.get("/agents/{agent_id}", response_model=AgentOut)
def get_agent(agent_id: int) -> dict:
    agent = db.get_agent_by_id(agent_id)
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    return agent


@app.post("/agent/ping")
def agent_ping(payload: PingPayload, agent: dict = Depends(verify_agent_request)) -> dict:
    db.record_audit(
        actor=agent["name"],
        action="POST /agent/ping",
        outcome="accepted",
        reason=f"Verified signature for message: {payload.message}",
    )
    return {
        "status": "ok",
        "agent": agent["name"],
        "reputation": agent["reputation"],
        "echo": payload.message,
    }


@app.post("/discover", response_model=DiscoverOut)
def discover_agent(
    payload: DiscoverRequest,
    requester: dict = Depends(verify_agent_request),
) -> dict:
    """Find the best matching active partner by skill, permission, and highest reputation."""
    skill = payload.required_skill.strip()
    permission = payload.required_permission.strip() if payload.required_permission else None

    candidates = []
    for candidate in db.list_agents():
        if candidate["stopped"]:
            continue
        if payload.exclude_self and candidate["id"] == requester["id"]:
            continue
        if skill not in candidate["skills"]:
            continue
        if permission and permission not in candidate["permissions"]:
            continue
        if candidate["reputation"] < payload.min_reputation:
            continue
        candidates.append(candidate)

    if not candidates:
        reason = (
            f"No eligible active agent found for skill='{skill}'"
            + (f", permission='{permission}'" if permission else "")
            + f", min_reputation={payload.min_reputation}."
        )
        db.record_audit(actor=requester["name"], action="POST /discover", outcome="rejected", reason=reason)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=reason)

    candidates.sort(key=lambda a: (-a["reputation"], a["id"]))
    selected = candidates[0]
    reason = (
        f"Selected {selected['name']} for skill='{skill}'"
        + (f", permission='{permission}'" if permission else "")
        + f"; highest reputation ({selected['reputation']}) among {len(candidates)} active match(es)."
    )
    db.record_audit(actor=requester["name"], action="POST /discover", outcome="accepted", reason=reason)
    return {
        "selected": selected,
        "reason": reason,
        "candidates_considered": len(candidates),
    }


@app.post("/tasks", response_model=TaskOut, status_code=status.HTTP_201_CREATED)
def submit_task(
    payload: TaskCreate,
    sender: dict = Depends(verify_agent_request),
) -> dict:
    """Submit a signed task, enforce stop checks before & mid-task, verify against original CSV."""
    receiver = db.get_agent_by_id(payload.receiver_id)
    if receiver is None:
        db.record_audit(
            actor=sender["name"],
            action="POST /tasks",
            outcome="rejected",
            reason=f"Receiver agent {payload.receiver_id} not found.",
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Receiver agent not found.")

    assert_not_stopped("POST /tasks", sender, receiver)

    if payload.submitted_output is not None and sender["id"] != receiver["id"]:
        reason = "submitted_output is allowed only when an agent submits its own work (sender_id == receiver_id)."
        db.record_audit(actor=sender["name"], action="POST /tasks", outcome="rejected", reason=reason)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    req_skill, req_perm = STAGE_REQUIREMENTS[payload.stage]
    if req_skill not in receiver["skills"] or req_perm not in receiver["permissions"]:
        reason = (
            f"{receiver['name']} lacks required skill='{req_skill}' or "
            f"permission='{req_perm}' for stage='{payload.stage}'."
        )
        db.record_audit(actor=sender["name"], action="POST /tasks", outcome="rejected", reason=reason)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    original_csv = _find_original_csv(payload.stage, payload.payload, payload.parent_task_id)

    if payload.submitted_output is not None:
        output_data = payload.submitted_output
        worker_note = "Agent submitted its own output for verification."
    else:
        try:
            output_data, worker_note = run_stage(payload.stage, payload.payload)
        except ValueError as exc:
            task = db.create_task(
                sender_id=sender["id"],
                receiver_id=receiver["id"],
                parent_task_id=payload.parent_task_id,
                stage=payload.stage,
                input_data=payload.payload,
                output_data=None,
                status="failed",
                verified=False,
                receipt_id=None,
                note=str(exc),
            )
            db.record_audit(
                actor=sender["name"],
                action="POST /tasks",
                outcome="rejected",
                reason=f"Task {task['id']} ({payload.stage}) failed: {exc}",
            )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    verified, check_reason = verify_stage_output(payload.stage, original_csv, output_data)
    receipt_id = uuid.uuid4().hex if verified else None
    note = f"{worker_note} Checker: {check_reason}"

    task, event, aborted = db.complete_task_if_active(
        sender_id=sender["id"],
        receiver_id=receiver["id"],
        parent_task_id=payload.parent_task_id,
        stage=payload.stage,
        input_data=payload.payload,
        output_data=output_data,
        verified=verified,
        receipt_id=receipt_id,
        note=note,
        check_reason=check_reason,
    )
    if aborted:
        db.record_audit(
            actor=sender["name"],
            action="POST /tasks",
            outcome="stopped",
            reason=task["note"],
        )
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail=task["note"])

    if verified:
        db.record_audit(
            actor=sender["name"],
            action="POST /tasks",
            outcome="accepted",
            reason=(
                f"Task {task['id']} ({payload.stage}) {sender['name']} -> {receiver['name']} VERIFIED "
                f"(rep {event['old_score']}->{event['new_score']})."
            ),
        )
    else:
        db.record_audit(
            actor=sender["name"],
            action="POST /tasks",
            outcome="rejected",
            reason=(
                f"Task {task['id']} ({payload.stage}) {receiver['name']} FAILED verification "
                f"(rep {event['old_score']}->{event['new_score']}): {check_reason}"
            ),
        )

    return task


@app.post("/reviews", response_model=ReviewOut, status_code=status.HTTP_201_CREATED)
def submit_review(
    payload: ReviewCreate,
    reviewer: dict = Depends(verify_agent_request),
) -> dict:
    """Submit one review per verified task receipt. Same-owner and untrusted gains are blocked."""
    task = db.get_task_by_receipt(payload.receipt_id.strip())
    if task is None or not task["verified"]:
        reason = "Invalid or unverified task receipt_id."
        db.record_audit(actor=reviewer["name"], action="POST /reviews", outcome="rejected", reason=reason)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    if reviewer["id"] != task["sender_id"]:
        reason = "Only the requester (sender) of the verified task may submit its review."
        db.record_audit(actor=reviewer["name"], action="POST /reviews", outcome="rejected", reason=reason)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    target = db.get_agent_by_id(task["receiver_id"])
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Reviewed agent not found.")

    ignored = False
    score_delta = 0
    if reviewer["owner"].strip().lower() == target["owner"].strip().lower():
        ignored = True
        reason = f"Same-owner review ignored ({reviewer['owner']} == {target['owner']})."
    elif reviewer["reputation"] < db.TRUSTED_THRESHOLD:
        reason = (
            f"Reviewer {reviewer['name']} is not yet trusted "
            f"(reputation {reviewer['reputation']} < {db.TRUSTED_THRESHOLD}); "
            "review recorded with no score change."
        )
    elif payload.rating >= 4:
        score_delta, gain_reason = _compute_gain(reviewer, target, base_gain=db.PASS_GAIN)
        reason = f"Positive review ({payload.rating}/5) for verified task {task['id']}. {gain_reason}"
    elif payload.rating <= 2:
        score_delta = -db.FAIL_PENALTY
        reason = f"Negative review ({payload.rating}/5) for task {task['id']} (-{db.FAIL_PENALTY})."
    else:
        reason = f"Neutral review ({payload.rating}/5) recorded with no reputation change."

    try:
        review = db.create_review(
            task_id=task["id"],
            receipt_id=task["receipt_id"],
            reviewer_id=reviewer["id"],
            target_id=target["id"],
            rating=payload.rating,
            comment=payload.comment.strip(),
            ignored=ignored,
            score_delta=score_delta,
            reason=reason,
        )
    except sqlite3.IntegrityError as exc:
        dup_reason = f"Task {task['id']} already has a review (one review per task)."
        db.record_audit(actor=reviewer["name"], action="POST /reviews", outcome="rejected", reason=dup_reason)
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=dup_reason) from exc

    db.apply_reputation_event(
        agent_id=target["id"],
        delta=score_delta,
        source="review",
        actor_id=reviewer["id"],
        actor_name=reviewer["name"],
        task_id=task["id"],
        reason=reason,
    )
    db.record_audit(
        actor=reviewer["name"],
        action="POST /reviews",
        outcome="accepted",
        reason=f"Review {review['id']} for {target['name']} (ignored={ignored}, delta={score_delta:+d}). {reason}",
    )
    return review


@app.post("/admin/agents/{agent_id}/stop", response_model=AgentOut, dependencies=[Depends(verify_admin_token)])
def admin_stop_agent(agent_id: int, payload: StopReason | None = None) -> dict:
    updated = db.set_agent_stopped(agent_id, True)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    note = payload.reason if payload else "Stopped by human operator."
    db.record_audit(
        actor="admin",
        action=f"POST /admin/agents/{agent_id}/stop",
        outcome="stopped",
        reason=f"Stopped {updated['name']}: {note}",
    )
    return updated


@app.post("/admin/agents/{agent_id}/resume", response_model=AgentOut, dependencies=[Depends(verify_admin_token)])
def admin_resume_agent(agent_id: int) -> dict:
    updated = db.set_agent_stopped(agent_id, False)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    db.record_audit(
        actor="admin",
        action=f"POST /admin/agents/{agent_id}/resume",
        outcome="resumed",
        reason=f"Resumed {updated['name']}.",
    )
    return updated


@app.post("/admin/stop-all", dependencies=[Depends(verify_admin_token)])
def admin_stop_all(payload: StopReason | None = None) -> dict[str, Any]:
    db.set_global_stopped(True)
    note = payload.reason if payload else "Global stop activated by human operator."
    db.record_audit(actor="admin", action="POST /admin/stop-all", outcome="stopped", reason=note)
    return {"global_stopped": True, "reason": note}


@app.post("/admin/resume-all", dependencies=[Depends(verify_admin_token)])
def admin_resume_all() -> dict[str, Any]:
    db.set_global_stopped(False)
    db.record_audit(
        actor="admin",
        action="POST /admin/resume-all",
        outcome="resumed",
        reason="Global stop cleared by human operator.",
    )
    return {"global_stopped": False}


def _resolve_self_url(request: Request) -> str:
    """Resolve the URL pointing back to this same server (local or deployed behind a proxy)."""
    configured = os.environ.get("AGENTNET_SELF_URL", "").strip()
    if configured:
        return configured.rstrip("/")
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
    host = request.headers.get("x-forwarded-host", "").split(",")[0].strip() or request.headers.get("host", "").strip()
    if proto and host:
        return f"{proto}://{host}".rstrip("/")
    return str(request.base_url).rstrip("/")


@app.post("/admin/run/{action}", dependencies=[Depends(verify_admin_token)])
def admin_run_script(action: str, request: Request) -> dict[str, Any]:
    """Run one of the fixed demo/attack scripts against this server (no user input in command)."""
    script_path = DEMO_SCRIPTS.get(action)
    if script_path is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown action '{action}'. Allowed: {', '.join(sorted(DEMO_SCRIPTS))}.",
        )

    env = os.environ.copy()
    env["AGENTNET_BASE_URL"] = _resolve_self_url(request)
    try:
        completed = subprocess.run(
            [sys.executable, str(script_path)],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=f"Script '{script_path.name}' timed out after 60s.",
        ) from exc

    output = (completed.stdout or "").strip()
    if completed.stderr:
        # Omit noisy starlette deprecation warnings from the side panel if stdout is clean.
        err_lines = [
            line for line in completed.stderr.splitlines()
            if "StarletteDeprecationWarning" not in line and "from starlette.testclient import TestClient" not in line
        ]
        stderr_clean = "\n".join(err_lines).strip()
        if stderr_clean:
            output = f"{output}\n\n[stderr]\n{stderr_clean}".strip()

    verdict_match = re.search(r"^Verdict:\s*(.+)$", output, flags=re.MULTILINE)
    verdict = verdict_match.group(1).strip() if verdict_match else ("COMPLETED" if completed.returncode == 0 else "ERROR")

    return {
        "action": action,
        "script": str(script_path.relative_to(PROJECT_ROOT)).replace("\\", "/"),
        "exit_code": completed.returncode,
        "verdict": verdict,
        "output": output or "(no output)",
    }


class PublicTaskOut(BaseModel):
    id: int
    sender_id: int
    receiver_id: int
    parent_task_id: int | None
    stage: str
    input_data: dict[str, Any]
    output_data: dict[str, Any] | None
    status: str
    verified: bool
    note: str
    created_at: str


class PublicReviewOut(BaseModel):
    id: int
    task_id: int
    reviewer_id: int
    target_id: int
    rating: int
    comment: str
    ignored: bool
    score_delta: int
    reason: str
    created_at: str


def _public_task(task: dict[str, Any]) -> dict[str, Any]:
    cleaned_input = {k: v for k, v in task["input_data"].items() if k != "csv_text"}
    public = {k: v for k, v in task.items() if k != "receipt_id"}
    public["input_data"] = cleaned_input
    return public


def _public_review(review: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in review.items() if k != "receipt_id"}


@app.get("/tasks", response_model=list[PublicTaskOut])
def list_tasks() -> list[dict]:
    return [_public_task(t) for t in db.list_tasks()]


@app.get("/tasks/{task_id}", response_model=PublicTaskOut)
def get_task(task_id: int) -> dict:
    task = db.get_task_by_id(task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
    return _public_task(task)


@app.get("/reviews", response_model=list[PublicReviewOut])
def list_reviews() -> list[dict]:
    return [_public_review(r) for r in db.list_reviews()]


@app.get("/reputation-events", response_model=list[ReputationEventOut])
def list_reputation_events() -> list[dict]:
    return db.list_reputation_events()


@app.get("/audit", response_model=list[AuditLogOut])
def get_audit_log() -> list[dict]:
    return db.list_audit_logs()


@app.get("/audit/verify", response_model=AuditVerifyOut)
def verify_audit() -> dict:
    """Verify the SHA-256 hash chain across all audit_log entries."""
    return db.verify_audit_log()


@app.get("/timeline")
def get_timeline(limit: int = 200) -> list[dict]:
    safe_limit = max(1, min(500, limit))
    return db.build_timeline(limit=safe_limit)
