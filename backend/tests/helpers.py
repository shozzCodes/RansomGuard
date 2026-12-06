"""Test helpers: fast settings, fake clock, a ready AppContext, and sample records."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from backend.app.auth import utcnow
from backend.app.config import Settings
from backend.app.context import build_context

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "artifacts" / "model"


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw) -> None:
        self.now += timedelta(**kw)


def fast_settings(tmp: str, **over) -> Settings:
    base = Settings(db_path=os.path.join(tmp, "t.db"), bundle_dir=str(BUNDLE),
                    scrypt_n=2**10, scrypt_r=8, scrypt_p=1, cookie_secure=False)
    return replace(base, **over)


def make_ctx(tmp: str, clock: FakeClock | None = None, **over):
    return build_context(fast_settings(tmp, **over), clock or utcnow)


def tmpdir():
    return tempfile.TemporaryDirectory()


def ref_features() -> dict:
    return json.loads((BUNDLE / "reference_stats.json").read_text())["features"]


def benign_record() -> dict:
    return {k: v["benign_median"] for k, v in ref_features().items()}


def malware_like_record() -> dict:
    """Pushes every used feature to the training extreme that raises the score most."""
    m = json.loads((BUNDLE / "model.json").read_text())
    ref, cols = ref_features(), m["feature_columns"]
    rec = {c: ref[c]["benign_median"] for c in cols}
    for j, coef in zip(m["used_idx"], m["coef"], strict=True):
        c = cols[j]
        rec[c] = ref[c]["max"] if coef > 0 else ref[c]["min"]
    return rec


GOOD_PW = "correct horse battery staple"


def setup_and_login(ctx, ip="1.2.3.4"):
    ctx.auth.setup("admin", GOOD_PW, ip)
    return ctx.auth.login("admin", GOOD_PW, ip)
