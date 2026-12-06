"""Dashboard summary: counts, trend, recent activity, running batches and model status."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta

from backend.app.app_settings import AppSettingsService
from backend.app.auth import utcnow
from backend.app.batches import BatchService
from backend.app.config import Settings
from backend.app.db import Database
from backend.app.errors import ApiError
from backend.app.model_service import ModelService
from backend.app.scans import VERDICT_KEYS, HistoryQuery, ScanService


class DashboardService:
    def __init__(self, db: Database, model: ModelService, scans: ScanService, batches: BatchService,
                 app_settings: AppSettingsService, settings: Settings,
                 clock: Callable[[], datetime] = utcnow) -> None:
        self.db, self.model, self.scans, self.batches = db, model, scans, batches
        self.app_settings, self.s, self.clock = app_settings, settings, clock

    def summary(self, days: int = 30) -> dict:
        if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 365:
            raise ApiError(400, "invalid_query", "days must be a whole number from 1 to 365.")
        now = self.clock()
        today = now.date()
        start = today - timedelta(days=days - 1)
        d7 = today - timedelta(days=6)
        with self.db.connect() as con:
            def by_verdict(where: str = "", args: tuple = ()) -> dict[str, int]:
                got = {r["verdict_key"]: r["n"] for r in con.execute(
                    f"SELECT verdict_key, COUNT(*) n FROM scans {where} GROUP BY verdict_key", args)}
                return {k: got.get(k, 0) for k in VERDICT_KEYS}

            all_time = by_verdict()
            period = by_verdict("WHERE created_at >= ?", (start.isoformat(),))
            n_today = con.execute("SELECT COUNT(*) FROM scans WHERE created_at >= ?",
                                  (today.isoformat(),)).fetchone()[0]
            n_7 = con.execute("SELECT COUNT(*) FROM scans WHERE created_at >= ?",
                              (d7.isoformat(),)).fetchone()[0]
            unusual = con.execute(
                "SELECT COUNT(*) FROM scans WHERE created_at >= ? AND json_array_length(out_of_range_json) >= ?",
                (start.isoformat(), self.s.unusual_input_min_features)).fetchone()[0]
            trend_rows = con.execute(
                "SELECT substr(created_at,1,10) d, verdict_key, COUNT(*) n FROM scans WHERE created_at >= ? "
                "GROUP BY d, verdict_key", (start.isoformat(),)).fetchall()
        grid = {(start + timedelta(days=i)).isoformat(): dict.fromkeys(VERDICT_KEYS, 0) for i in range(days)}
        for r in trend_rows:
            if r["d"] in grid:
                grid[r["d"]][r["verdict_key"]] = r["n"]
        total_period = sum(period.values())
        t = self.model.info()["thresholds"] if self.model.available else None
        return {
            "generated_at": now.isoformat(timespec="seconds"),
            "period_days": days,
            "totals": {"all_time": sum(all_time.values()), "today": n_today, "last_7_days": n_7,
                       "by_verdict_all_time": all_time, "by_verdict_period": period},
            "flagged_rate": round(period["malware_like"] / total_period, 4) if total_period else None,
            "needs_review": period["review"],
            "unusual_inputs": unusual,
            "trend": [{"date": d, **c} for d, c in grid.items()],
            "recent_scans": self.scans.list(HistoryQuery(limit=10))["items"],
            "batches": {"active": self.batches.active(), "recent": self.batches.list(limit=5)["items"]},
            "model": {"ready": self.model.available, "version": self.model.version if self.model.available else None,
                      "thresholds": t},
        }
