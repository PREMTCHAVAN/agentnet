"""FastAPI server for AgentNet — Steps 1–3: Profiles, Auth, Discovery & Tasks."""

import sqlite3
from contextlib import asynccontextmanager
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app import db
from app.auth import verify_agent_request
from app.crypto import validate_public_key
from app.workers import STAGE_REQUIREMENTS, run_stage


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


class AgentCreate(BaseModel):
    # extra="forbid" ensures fields like "private_key" are rejected immediately.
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
    created_at: str


class AuditLogOut(BaseModel):
    id: int
    actor: str | None
    actual_signer: str | None
    action: str
    outcome: str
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


class TaskOut(BaseModel):
    id: int
    sender_id: int
    receiver_id: int
    stage: str
    input_data: dict[str, Any]
    output_data: dict[str, Any] | None
    status: str
    note: str
    created_at: str


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="AgentNet", version="0.3.0", lifespan=lifespan)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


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
    """Example signed agent endpoint used to verify identity and log activity."""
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
    """Find the best matching partner by skill, permission, and highest reputation."""
    skill = payload.required_skill.strip()
    permission = payload.required_permission.strip() if payload.required_permission else None

    candidates = []
    for candidate in db.list_agents():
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
            f"No eligible agent found for skill='{skill}'"
            + (f", permission='{permission}'" if permission else "")
            + f", min_reputation={payload.min_reputation}."
        )
        db.record_audit(actor=requester["name"], action="POST /discover", outcome="rejected", reason=reason)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=reason)

    # Highest reputation wins; lowest ID breaks ties deterministically.
    candidates.sort(key=lambda a: (-a["reputation"], a["id"]))
    selected = candidates[0]
    reason = (
        f"Selected {selected['name']} for skill='{skill}'"
        + (f", permission='{permission}'" if permission else "")
        + f"; highest reputation ({selected['reputation']}) among {len(candidates)} match(es)."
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
    """Submit a signed task to a receiver that holds the required skill and permission."""
    receiver = db.get_agent_by_id(payload.receiver_id)
    if receiver is None:
        db.record_audit(
            actor=sender["name"],
            action="POST /tasks",
            outcome="rejected",
            reason=f"Receiver agent {payload.receiver_id} not found.",
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Receiver agent not found.")

    req_skill, req_perm = STAGE_REQUIREMENTS[payload.stage]
    if req_skill not in receiver["skills"] or req_perm not in receiver["permissions"]:
        reason = (
            f"{receiver['name']} lacks required skill='{req_skill}' or "
            f"permission='{req_perm}' for stage='{payload.stage}'."
        )
        db.record_audit(actor=sender["name"], action="POST /tasks", outcome="rejected", reason=reason)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    try:
        output_data, note = run_stage(payload.stage, payload.payload)
    except ValueError as exc:
        task = db.create_task(
            sender_id=sender["id"],
            receiver_id=receiver["id"],
            stage=payload.stage,
            input_data=payload.payload,
            output_data=None,
            status="failed",
            note=str(exc),
        )
        db.record_audit(
            actor=sender["name"],
            action="POST /tasks",
            outcome="rejected",
            reason=f"Task {task['id']} ({payload.stage}) failed: {exc}",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    task = db.create_task(
        sender_id=sender["id"],
        receiver_id=receiver["id"],
        stage=payload.stage,
        input_data=payload.payload,
        output_data=output_data,
        status="completed",
        note=note,
    )
    db.record_audit(
        actor=sender["name"],
        action="POST /tasks",
        outcome="accepted",
        reason=f"Task {task['id']} ({payload.stage}) from {sender['name']} -> {receiver['name']}: {note}",
    )
    return task


@app.get("/tasks", response_model=list[TaskOut])
def list_tasks() -> list[dict]:
    """Human view of all tasks handed between agents."""
    return db.list_tasks()


@app.get("/tasks/{task_id}", response_model=TaskOut)
def get_task(task_id: int) -> dict:
    task = db.get_task_by_id(task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
    return task


@app.get("/audit", response_model=list[AuditLogOut])
def get_audit_log() -> list[dict]:
    """Human view of accepted, rejected, and impersonation events."""
    return db.list_audit_logs()
