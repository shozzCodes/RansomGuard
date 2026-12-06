from backend.app.errors import ApiError
from backend.app.ingest import validate_single
from backend.tests.helpers import FakeClock, benign_record, make_ctx, malware_like_record, tmpdir


def _err(fn, *a, **k):
    try:
        fn(*a, **k)
    except ApiError as e:
        return e
    raise AssertionError("expected ApiError")


def _scan(ctx, rec):
    return ctx.scans.create("admin", validate_single({"features": rec}, ctx.model.cols))


def test_defaults_and_public_shape():
    with tmpdir() as d:
        ctx = make_ctx(d)
        pub = ctx.app_settings.public()
        assert pub["settings"] == {"retention_days": 30, "store_features": True, "theme": "system",
                                   "threshold_override_logit": None}
        t = pub["threshold"]
        assert t["override_active"] is False and t["default_logit"] == t["active_logit"]
        assert t["allowed_range_logit"][0] == ctx.model.t_review and "validated" in t["warning"]


def test_update_persists_and_is_audited_without_touching_other_keys():
    with tmpdir() as d:
        ctx = make_ctx(d)
        ctx.app_settings.update("admin", {"retention_days": 7, "theme": "dark"}, "1.1.1.1")
        again = make_ctx(d)  # new process, same database
        assert again.app_settings.get("retention_days") == 7 and again.app_settings.get("theme") == "dark"
        assert again.app_settings.get("store_features") is True
        with ctx.db.connect() as c:
            rows = c.execute("SELECT action, target FROM audit_log WHERE action='setting_changed'").fetchall()
        assert {r["target"] for r in rows} == {"retention_days", "theme"}


def test_invalid_settings_rejected_and_nothing_written():
    with tmpdir() as d:
        ctx = make_ctx(d)
        for bad in ({"retention_days": -1}, {"retention_days": 4000}, {"retention_days": "30"},
                    {"retention_days": True}, {"store_features": "yes"}, {"theme": "neon"},
                    {"unknown": 1}, {}, "nope"):
            assert _err(ctx.app_settings.update, "admin", bad).code == "invalid_setting", bad
        assert _err(ctx.app_settings.update, "admin", {"retention_days": 5, "theme": "neon"}).status == 400
        assert ctx.app_settings.get("retention_days") == 30  # all-or-nothing


def test_threshold_override_range_is_enforced():
    with tmpdir() as d:
        ctx = make_ctx(d)
        lo, hi = ctx.model.override_range()
        for bad in (lo - 0.01, hi + 0.01, float("nan"), float("inf"), "3", True):
            e = _err(ctx.app_settings.update, "admin", {"threshold_override_logit": bad})
            assert e.code == "invalid_setting"
        assert ctx.model.t_high == ctx.model.t_high_default


def test_override_changes_verdicts_for_new_scans_only_and_resets():
    with tmpdir() as d:
        ctx = make_ctx(d)
        rec = malware_like_record()
        before = _scan(ctx, rec)
        assert before["verdict"]["key"] == "malware_like"
        _, hi = ctx.model.override_range()
        ctx.app_settings.update("admin", {"threshold_override_logit": hi})  # very high cutoff
        assert ctx.model.t_high == hi
        after = _scan(ctx, rec)
        assert after["thresholds"]["malware_like_logit"] == hi
        assert after["verdict"]["key"] == ("review" if after["score"]["logit"] < hi else "malware_like")
        assert ctx.scans.get(before["id"])["thresholds"]["malware_like_logit"] == ctx.model.t_high_default
        assert ctx.app_settings.public()["threshold"]["override_active"] is True
        assert ctx.model.info()["thresholds"]["override_active"] is True
        ctx.app_settings.update("admin", {"threshold_override_logit": None})
        assert ctx.model.t_high == ctx.model.t_high_default and _scan(ctx, rec)["verdict"]["key"] == "malware_like"


def test_override_survives_restart():
    with tmpdir() as d:
        ctx = make_ctx(d)
        lo, hi = ctx.model.override_range()
        mid = (ctx.model.t_high_default + hi) / 2
        ctx.app_settings.update("admin", {"threshold_override_logit": mid})
        assert make_ctx(d).model.t_high == mid


def test_setting_equal_to_default_is_stored_as_no_override():
    with tmpdir() as d:
        ctx = make_ctx(d)
        ctx.app_settings.update("admin", {"threshold_override_logit": ctx.model.t_high_default})
        assert ctx.app_settings.get("threshold_override_logit") is None
        assert ctx.app_settings.public()["threshold"]["override_active"] is False


def test_store_features_setting_takes_effect_immediately():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        a = _scan(ctx, benign_record())
        assert a["features"] is not None
        ctx.app_settings.update("admin", {"store_features": False})
        b = _scan(ctx, benign_record())
        assert b["features"] is None and ctx.scans.get(a["id"])["features"] is not None
