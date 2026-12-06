import time

from backend.app.errors import ApiError
from backend.app.ingest import validate_single
from backend.app.retention import RetentionScheduler
from backend.app.scans import HistoryQuery
from backend.tests.helpers import (
    GOOD_PW,
    FakeClock,
    benign_record,
    make_ctx,
    malware_like_record,
    tmpdir,
)


def _mk(ctx, rec):
    return ctx.scans.create("admin", validate_single({"features": rec}, ctx.model.cols))["id"]


# ---------------------------------------------------------------------------- dashboard
def test_empty_dashboard_is_well_formed():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        s = ctx.dashboard.summary(7)
        assert s["totals"]["all_time"] == 0 and s["flagged_rate"] is None and s["recent_scans"] == []
        assert len(s["trend"]) == 7 and all(sum(t[k] for k in ("malware_like", "review", "low")) == 0 for t in s["trend"])
        assert s["model"]["ready"] is True and s["batches"] == {"active": [], "recent": []}


def test_dashboard_counts_trend_and_flagged_rate():
    with tmpdir() as d:
        clock = FakeClock()  # 2026-01-01 12:00
        ctx = make_ctx(d, clock)
        _mk(ctx, malware_like_record())
        _mk(ctx, benign_record())
        clock.advance(days=1)
        _mk(ctx, malware_like_record())
        _mk(ctx, malware_like_record())
        _mk(ctx, benign_record())
        s = ctx.dashboard.summary(3)
        assert s["totals"]["all_time"] == 5 and s["totals"]["today"] == 3 and s["totals"]["last_7_days"] == 5
        assert s["totals"]["by_verdict_all_time"] == {"malware_like": 3, "review": 0, "low": 2}
        assert s["flagged_rate"] == 0.6 and s["needs_review"] == 0
        by_day = {t["date"]: t for t in s["trend"]}
        assert [t["date"] for t in s["trend"]] == ["2025-12-31", "2026-01-01", "2026-01-02"]
        assert by_day["2025-12-31"]["low"] == 0 and by_day["2026-01-01"]["malware_like"] == 1
        assert by_day["2026-01-02"]["malware_like"] == 2 and by_day["2026-01-02"]["low"] == 1
        assert len(s["recent_scans"]) == 5 and s["recent_scans"][0]["verdict"]["key"] in ("low", "malware_like")


def test_dashboard_period_excludes_old_scans_and_flags_unusual_inputs():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        _mk(ctx, benign_record())
        clock.advance(days=40)
        odd = benign_record()
        for c in ctx.model.cols[:3]:
            odd[c] = ctx.model.hi[ctx.model.cols.index(c)] + 10_000
        _mk(ctx, odd)
        s = ctx.dashboard.summary(30)
        assert s["totals"]["all_time"] == 2 and sum(s["totals"]["by_verdict_period"].values()) == 1
        assert s["unusual_inputs"] == 1


def test_dashboard_shows_active_batches_and_validates_days():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        from backend.tests.test_batches import csv_bytes
        ctx.batches.submit("admin", "a.csv", csv_bytes([benign_record()] * 3))
        s = ctx.dashboard.summary(7)
        assert [b["status"] for b in s["batches"]["active"]] == ["queued"]
        ctx.batches.run_pending()
        assert ctx.dashboard.summary(7)["batches"]["active"] == []
        assert ctx.dashboard.summary(7)["totals"]["all_time"] == 3
        for bad in (0, 366, -1, "7", True, 1.5):
            try:
                ctx.dashboard.summary(bad)
            except ApiError as e:
                assert e.code == "invalid_query"
            else:
                raise AssertionError(bad)


def test_dashboard_without_model_still_loads():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock(), bundle_dir=d + "/missing")
        s = ctx.dashboard.summary(7)
        assert s["model"] == {"ready": False, "version": None, "thresholds": None}


# ---------------------------------------------------------------------------- retention
def test_purge_deletes_only_data_older_than_retention():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        old = _mk(ctx, benign_record())
        clock.advance(days=20)
        recent = _mk(ctx, benign_record())
        ctx.app_settings.update("admin", {"retention_days": 7})
        out = ctx.retention.purge()
        assert out["scans"] == 1
        assert ctx.scans.list(HistoryQuery())["total"] == 1
        assert ctx.scans.get(recent)["id"] == recent
        try:
            ctx.scans.get(old)
        except ApiError as e:
            assert e.status == 404
        with ctx.db.connect() as c:
            assert c.execute("SELECT COUNT(*) FROM audit_log WHERE action='retention_purge'").fetchone()[0] == 1


def test_zero_retention_keeps_everything():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        _mk(ctx, benign_record())
        clock.advance(days=3000)
        ctx.app_settings.update("admin", {"retention_days": 0})
        assert ctx.retention.purge()["scans"] == 0


def test_batches_purged_but_active_ones_kept():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock, batch_queue_size=5)
        from backend.tests.test_batches import csv_bytes
        done = ctx.batches.submit("admin", "a.csv", csv_bytes([benign_record()]))["id"]
        ctx.batches.run_pending()
        waiting = ctx.batches.submit("admin", "b.csv", csv_bytes([benign_record()]))["id"]  # stays queued
        clock.advance(days=40)
        ctx.app_settings.update("admin", {"retention_days": 7})
        out = ctx.retention.purge()
        assert out["batches"] == 1 and out["scans"] == 1
        assert ctx.batches.get(waiting)["status"] == "queued"
        try:
            ctx.batches.get(done)
        except ApiError as e:
            assert e.status == 404


def test_purge_cleans_sessions_attempts_and_ancient_audit_but_keeps_recent_audit():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        ctx.auth.setup("admin", GOOD_PW, "1.1.1.1")
        ctx.auth.login("admin", GOOD_PW, "1.1.1.1")
        clock.advance(days=13)  # beyond the 12 h session limit, inside the 30-day attempt window
        out = ctx.retention.purge()
        assert out["sessions"] == 1 and out["login_attempts"] == 0 and out["audit"] == 0
        clock.advance(days=400)
        out = ctx.retention.purge()
        assert out["login_attempts"] >= 1 and out["audit"] >= 2


def test_purge_is_idempotent_and_touches_nothing_else():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        ctx.auth.setup("admin", GOOD_PW, None)
        _mk(ctx, benign_record())
        ctx.retention.purge()
        again = ctx.retention.purge()
        assert not any(again.values()) and not ctx.auth.setup_required()


def test_scheduler_runs_immediately_repeats_and_survives_errors():
    calls = []

    class Svc:
        def purge(self):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("boom")

    s = RetentionScheduler(Svc(), interval_s=0.05)
    s.start()
    time.sleep(0.4)
    s.stop()
    n = len(calls)
    assert n >= 3  # kept going after the first call raised
    time.sleep(0.2)
    assert len(calls) == n  # really stopped
