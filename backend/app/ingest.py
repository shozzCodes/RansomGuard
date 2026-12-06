"""Validation of submitted records. Everything is treated as untrusted numeric text."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

from backend.app.errors import ApiError, bad_request

_SAMPLE_ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,64}$")
IGNORED = ("Category", "Class")
MAX_ABS = 1e12
MAX_KEYS = 200
SHOW = 20  # cap on names echoed back in an error


@dataclass
class Record:
    features: dict[str, float]
    sample_id: str | None
    notices: list[str] = field(default_factory=list)


def validate_sample_id(v: Any) -> str | None:
    if v is None:
        return None
    if not isinstance(v, str) or not _SAMPLE_ID_RE.match(v):
        raise bad_request("invalid_sample_id", "sample_id must be 1-64 characters: letters, digits and . _ : @ / -")
    return v


def validate_features(raw: Any, columns: list[str]) -> tuple[dict[str, float], list[str]]:
    if not isinstance(raw, dict):
        raise bad_request("invalid_request", "'features' must be an object mapping column names to numbers.")
    if len(raw) > MAX_KEYS:
        raise bad_request("invalid_columns", "Too many fields in 'features'.", max=MAX_KEYS)
    notices = [f"Ignored column '{c}' (never used for prediction)." for c in IGNORED if c in raw]
    data = {k: v for k, v in raw.items() if k not in IGNORED}
    want = set(columns)
    missing = [c for c in columns if c not in data]
    unexpected = sorted(k for k in data if k not in want)
    if missing or unexpected:
        raise ApiError(
            400, "invalid_columns", "The submitted columns do not match the expected 55 features.",
            {"missing": missing[:SHOW], "missing_count": len(missing),
             "unexpected": [str(u)[:64] for u in unexpected[:SHOW]], "unexpected_count": len(unexpected)},
        )
    out: dict[str, float] = {}
    bad: list[str] = []
    for k in columns:
        v = data[k]
        if isinstance(v, bool) or not isinstance(v, int | float) or not math.isfinite(v) or abs(v) > MAX_ABS:
            bad.append(k)
        else:
            out[k] = float(v)
    if bad:
        raise ApiError(
            400, "invalid_value",
            "Every feature must be a finite number (no text, empty values, NaN or infinity).",
            {"fields": bad[:SHOW], "count": len(bad)},
        )
    return out, notices


def validate_single(payload: Any, columns: list[str]) -> Record:
    if not isinstance(payload, dict) or "features" not in payload:
        raise bad_request("invalid_request", "Body must be an object with a 'features' field.")
    extra = set(payload) - {"features", "sample_id"}
    if extra:
        raise bad_request("invalid_request", "Unknown top-level fields.", unexpected=sorted(map(str, extra))[:SHOW])
    feats, notices = validate_features(payload["features"], columns)
    return Record(feats, validate_sample_id(payload.get("sample_id")), notices)
