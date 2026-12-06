"""Application settings stored in the database, with validation and guard rails.

Changing the malware-like threshold is allowed but guarded: bounded range, audit-logged, takes effect
for new scans only, and the response always carries the trade-off warning and the validated default.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from datetime import datetime

from backend.app.auth import audit, iso, utcnow
from backend.app.config import Settings
from backend.app.db import Database
from backend.app.errors import ApiError, bad_request
from backend.app.model_service import ModelService

THEMES = ("system", "light", "dark")
WARNING = (
    "Raising the threshold reduces false alarms but can miss malware; lowering it flags more samples "
    "and adds alerts to review. The default was validated on the training data; a changed value was not."
)


class AppSettingsService:
    def __init__(self, db: Database, settings: Settings, model: ModelService,
                 clock: Callable[[], datetime] = utcnow) -> None:
        self.db, self.s, self.model, self.clock = db, settings, model, clock
        self.apply_to_model()

    # ------------------------------------------------------------------ read
    def _defaults(self) -> dict:
        return {"retention_days": self.s.retention_days, "store_features": self.s.store_features,
                "theme": "system", "threshold_override_logit": None}

    def _stored(self) -> dict:
        with self.db.connect() as con:
            return {r["key"]: json.loads(r["value"]) for r in con.execute("SELECT key, value FROM app_settings")}

    def get(self, key: str):
        return {**self._defaults(), **self._stored()}[key]

    def apply_to_model(self) -> None:
        if self.model.available:
            self.model.set_threshold_override(self.get("threshold_override_logit"))

    def public(self) -> dict:
        vals = {**self._defaults(), **self._stored()}
        out = {"settings": vals}
        if self.model.available:
            lo, hi = self.model.override_range()
            out["threshold"] = {
                "default_logit": self.model.t_high_default, "active_logit": self.model.t_high,
                "override_active": self.model.t_high != self.model.t_high_default,
                "allowed_range_logit": [lo, hi], "review_logit": self.model.t_review,
                "warning": WARNING,
            }
        return out

    # ------------------------------------------------------------------ write
    def update(self, actor: str, changes: dict, ip: str | None = None) -> dict:
        if not isinstance(changes, dict) or not changes:
            raise bad_request("invalid_setting", "Send an object with the settings to change.")
        unknown = sorted(set(changes) - set(self._defaults()))
        if unknown:
            raise bad_request("invalid_setting", "Unknown setting.", unknown=[str(u)[:40] for u in unknown])
        clean = {k: self._validate(k, v) for k, v in changes.items()}
        now = iso(self.clock())
        with self.db.connect() as con:
            for k, v in clean.items():
                con.execute("INSERT INTO app_settings (key, value, updated_at) VALUES (?,?,?) "
                            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                            (k, json.dumps(v), now))
                audit(con, self.clock, actor, "setting_changed", target=k, ip=ip, detail=json.dumps(v))
        self.apply_to_model()
        return self.public()

    def _validate(self, key: str, v):
        def fail(msg: str):
            raise ApiError(400, "invalid_setting", msg, {"setting": key})
        if key == "retention_days":
            if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 3650:
                fail("retention_days must be a whole number from 0 (keep forever) to 3650.")
            return v
        if key == "store_features":
            if not isinstance(v, bool):
                fail("store_features must be true or false.")
            return v
        if key == "theme":
            if v not in THEMES:
                fail(f"theme must be one of {', '.join(THEMES)}.")
            return v
        if key == "threshold_override_logit":
            if v is None:
                return None  # reset to the validated default
            if isinstance(v, bool) or not isinstance(v, int | float) or not math.isfinite(v):
                fail("The threshold must be a finite number, or null to restore the default.")
            if not self.model.available:
                raise ApiError(503, "model_unavailable", "The detection model is not available right now.")
            lo, hi = self.model.override_range()
            if not lo <= v <= hi:
                raise ApiError(400, "invalid_setting", "The threshold is outside the allowed range.",
                               {"setting": key, "allowed_min": lo, "allowed_max": hi})
            return None if v == self.model.t_high_default else float(v)
        raise AssertionError(key)
