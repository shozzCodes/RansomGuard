"""Builds the service container used by the HTTP layer."""

from __future__ import annotations

from dataclasses import dataclass

from backend.app.app_settings import AppSettingsService
from backend.app.auth import AuthService, utcnow
from backend.app.batches import BatchService
from backend.app.config import Settings
from backend.app.dashboard import DashboardService
from backend.app.db import Database
from backend.app.logging_setup import get_logger, log
from backend.app.model_service import ModelService
from backend.app.reports import ReportService
from backend.app.retention import RetentionScheduler, RetentionService
from backend.app.scans import ScanService
from backend.app.security import RateLimiter

logger = get_logger("startup")


@dataclass
class AppContext:
    settings: Settings
    db: Database
    model: ModelService
    auth: AuthService
    app_settings: AppSettingsService
    scans: ScanService
    batches: BatchService
    dashboard: DashboardService
    retention: RetentionService
    reports: ReportService
    scheduler: RetentionScheduler
    limiter: RateLimiter

    def readiness(self) -> dict:
        db_ok = self.db.is_current()
        return {"ready": db_ok and self.model.available, "database": db_ok,
                "model": self.model.available, "model_status": self.model.reason}


def build_context(settings: Settings, clock=utcnow) -> AppContext:
    db = Database(settings.db_path)
    db.migrate()
    model = ModelService(settings.bundle_dir, settings.feature_dictionary, settings.unusual_input_min_features)
    if not model.available:
        log(logger, "model bundle NOT loaded; scoring disabled", reason=model.reason)
    app_settings = AppSettingsService(db, settings, model, clock)
    scans = ScanService(db, model, settings, clock, app_settings)
    batches = BatchService(db, model, scans, settings, clock)
    batches.recover()  # nothing survives a restart mid-processing: mark it failed, never hanging
    retention = RetentionService(db, app_settings, clock)
    return AppContext(settings, db, model, AuthService(db, settings, clock), app_settings, scans, batches,
                      DashboardService(db, model, scans, batches, app_settings, settings, clock), retention,
                      ReportService(db, model, scans, batches, clock), RetentionScheduler(retention), RateLimiter())
