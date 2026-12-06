"""Runtime settings, read from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PKG = Path(__file__).resolve().parent


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    db_path: str = "data/ransomguard.db"
    bundle_dir: str = "artifacts/model"
    feature_dictionary: str = str(PKG / "data" / "feature_dictionary.json")
    frontend_origin: str = "http://localhost:5173"
    enable_docs: bool = False  # Swagger UI off by default; the OpenAPI JSON is always served
    trusted_hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "testserver")
    cookie_secure: bool = True  # set RG_COOKIE_SECURE=0 only for plain-http local development
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    store_features: bool = True  # privacy: False stores scores/explanations only
    max_json_bytes: int = 1_000_000
    max_upload_bytes: int = 10 * 1024 * 1024  # CSV batch upload
    max_batch_rows: int = 50_000
    batch_queue_size: int = 3  # uploads waiting to be processed
    retention_days: int = 30  # default; changeable in settings, 0 = keep forever
    login_window_minutes: int = 15
    login_max_failures_ip: int = 5
    login_max_failures_user: int = 10
    rate_limit_per_minute: int = 120
    unusual_input_min_features: int = 3
    scrypt_n: int = 2**15  # OWASP-listed scrypt cost: N=2^15, r=8, p=3
    scrypt_r: int = 8
    scrypt_p: int = 3

    @property
    def cookie_name(self) -> str:
        return "__Host-rg_session" if self.cookie_secure else "rg_session"

    @staticmethod
    def from_env() -> Settings:
        d = Settings()
        return Settings(
            db_path=os.environ.get("RG_DB_PATH", d.db_path),
            bundle_dir=os.environ.get("RG_BUNDLE_DIR", d.bundle_dir),
            frontend_origin=os.environ.get("RG_FRONTEND_ORIGIN", d.frontend_origin),
            trusted_hosts=tuple(
                h.strip() for h in os.environ.get("RG_TRUSTED_HOSTS", ",".join(d.trusted_hosts)).split(",")
            ),
            enable_docs=_bool("RG_ENABLE_DOCS", d.enable_docs),
            cookie_secure=_bool("RG_COOKIE_SECURE", d.cookie_secure),
            session_idle_minutes=_int("RG_SESSION_IDLE_MINUTES", d.session_idle_minutes),
            session_absolute_hours=_int("RG_SESSION_ABSOLUTE_HOURS", d.session_absolute_hours),
            store_features=_bool("RG_STORE_FEATURES", d.store_features),
            max_json_bytes=_int("RG_MAX_JSON_BYTES", d.max_json_bytes),
            max_upload_bytes=_int("RG_MAX_UPLOAD_BYTES", d.max_upload_bytes),
            max_batch_rows=_int("RG_MAX_BATCH_ROWS", d.max_batch_rows),
            retention_days=_int("RG_RETENTION_DAYS", d.retention_days),
            rate_limit_per_minute=_int("RG_RATE_LIMIT_PER_MINUTE", d.rate_limit_per_minute),
        )
