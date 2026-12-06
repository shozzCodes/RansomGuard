"""Data retention: delete scans, batches and report records older than the configured number of days,
plus expired sessions and old login attempts. Runs at startup and then hourly."""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import datetime, timedelta

from backend.app.app_settings import AppSettingsService
from backend.app.auth import audit, iso, utcnow
from backend.app.batches import ACTIVE
from backend.app.db import Database
from backend.app.logging_setup import get_logger, log

logger = get_logger("retention")
LOGIN_ATTEMPT_DAYS = 30
AUDIT_DAYS = 365  # the audit trail is kept much longer than user data


class RetentionService:
    def __init__(self, db: Database, app_settings: AppSettingsService,
                 clock: Callable[[], datetime] = utcnow) -> None:
        self.db, self.app_settings, self.clock = db, app_settings, clock

    def purge(self) -> dict:
        now = self.clock()
        days = self.app_settings.get("retention_days")
        out = {"scans": 0, "batches": 0, "reports": 0, "sessions": 0, "login_attempts": 0, "audit": 0}
        with self.db.connect() as con:
            if days and days > 0:
                cutoff = iso(now - timedelta(days=days))
                out["scans"] = con.execute("DELETE FROM scans WHERE created_at < ?", (cutoff,)).rowcount
                out["batches"] = con.execute(
                    f"DELETE FROM batches WHERE created_at < ? AND status NOT IN ({','.join('?' * len(ACTIVE))})",
                    (cutoff, *ACTIVE)).rowcount
                out["reports"] = con.execute("DELETE FROM reports WHERE created_at < ?", (cutoff,)).rowcount
            out["sessions"] = con.execute("DELETE FROM sessions WHERE expires_at < ?", (iso(now),)).rowcount
            out["login_attempts"] = con.execute(
                "DELETE FROM login_attempts WHERE ts < ?", (iso(now - timedelta(days=LOGIN_ATTEMPT_DAYS)),)).rowcount
            out["audit"] = con.execute(
                "DELETE FROM audit_log WHERE ts < ?", (iso(now - timedelta(days=AUDIT_DAYS)),)).rowcount
            if out["scans"] or out["batches"] or out["reports"]:
                audit(con, self.clock, None, "retention_purge", detail=f"days={days} " + " ".join(
                    f"{k}={v}" for k, v in out.items() if v))
        if any(out.values()):
            log(logger, "retention purge", **out)
        return out


class RetentionScheduler:
    def __init__(self, service, interval_s: float = 3600.0) -> None:
        self.service, self.interval = service, interval_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="retention", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.service.purge()
            except Exception as e:  # never let the scheduler die
                log(logger, "retention error", exc_type=type(e).__name__)
            self._stop.wait(self.interval)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
