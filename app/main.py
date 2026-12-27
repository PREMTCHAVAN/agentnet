"""FastAPI server for AgentNet — Step 1: Agent Registration."""

import sqlite3
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app import db
from app.crypto import validate_public_key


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
    created_at: str


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="AgentNet", version="0.1.0", lifespan=lifespan)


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
