import json
from datetime import UTC, datetime
from hashlib import sha256
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


def utc():
    return datetime.now(UTC).isoformat()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(obj):
    return sha256(canonical(obj).encode()).hexdigest()


class Artifact(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    domain: str
    kind: str
    value: str = Field(max_length=500)
    path: tuple[str, ...] = ()
    location: str
    method: str
    status: Literal["OBSERVED", "DERIVED"] = "OBSERVED"
    rank: int = Field(default=1, ge=0, le=3)
    entities: tuple[str, ...] = ()
    original_time: str = ""
    timestamp: str = ""


class Result(BaseModel):
    artifacts: list[Artifact] = Field(default_factory=list, max_length=3000)
    gaps: list[str] = Field(default_factory=list, max_length=200)
    engines: list[str] = Field(default_factory=list, max_length=100)
