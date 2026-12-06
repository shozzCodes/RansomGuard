"""Request bodies. Field-level rules live in the core (ingest/security); these only fix the shape."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SetupIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class ChangePasswordIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class ScanIn(BaseModel):
    """`features` is validated by backend.app.ingest so errors use our stable error codes."""

    model_config = ConfigDict(extra="allow")
    features: dict[str, Any]
    sample_id: Any = None
