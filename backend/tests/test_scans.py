import io
import logging

from backend.app.errors import ApiError
from backend.app.ingest import validate_single
from backend.app.logging_setup import JsonFormatter
from backend.tests.helpers import (FakeClock, benign_record, make_ctx, malware_like_record,
                                   setup_and_login, tmpdir)


def _scan(ctx, rec, **kw):
    r = validate_single({"features": rec, **kw}, ctx.model.cols)
    return ctx.scans.create("admin", r, "1.2.3.4")


def test_create_and_get_scan_shape():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        out = _scan(ctx, malware_like_record(), sample_id="host-7")
        assert out["verdict"] == {"key": "malware_like", "label": "Malware-like profile"}
        assert out["sample_id"] == "host-7" and out["model"]["version"] == ctx.model.version
        assert out["thresholds"]["malware_like_logit"] == ctx.model.t_high
        assert 0.5 < out["score"]["probability"] <= 1 and out["explanation"]["raises_score"]
        assert "not antivirus" in out["advisory"].lower()
        assert ctx.scans.get(out["id"])["score"] == out["score"]


def test_benign_record_low_verdict():
    with tmpdir() as d:
        ctx = make_ctx(d)
        assert _scan(ctx, benign_record())["verdict"]["key"] == "low"


def test_unusual_input_flag_and_notices():
    with tmpdir() as d:
        ctx = make_ctx(d)
        rec = benign_record()
        for c in ctx.model.cols[:3]:
            rec[c] = ctx.model.hi[ctx.model.cols.index(c)] + 10_000
        rec["Category"] = "Benign"
        out = _scan(ctx, rec)
        assert out["input"]["unusual"] and len(out["input"]["out_of_range"]) == 3
        assert out["input"]["notices"] and "Category" in out["input"]["notices"][0]


def test_privacy_setting_stores_no_feature_values():
    with tmpdir() as d:
        ctx = make_ctx(d, store_features=False)
        out = _scan(ctx, malware_like_record())
        assert ctx.scans.get(out["id"])["features"] is None
        with ctx.db.connect() as c:
            assert c.execute("SELECT features_json FROM scans").fetchone()[0] is None
        ctx2 = make_ctx(d, store_features=True)  # same db, setting back on
        out2 = _scan(ctx2, malware_like_record())
        assert ctx2.scans.get(out2["id"])["features"] is not None


def test_delete_and_not_found_and_audit():
    with tmpdir() as d:
        ctx = make_ctx(d)
        out = _scan(ctx, benign_record())
        ctx.scans.delete("admin", out["id"], "1.2.3.4")
        for fn, args in ((ctx.scans.get, (out["id"],)), (ctx.scans.delete, ("admin", out["id"]))):
            try:
                fn(*args)
            except ApiError as e:
                assert e.status == 404
            else:
                raise AssertionError("expected 404")
        with ctx.db.connect() as c:
            acts = [r["action"] for r in c.execute("SELECT action FROM audit_log ORDER BY id")]
        assert acts == ["scan_created", "scan_deleted"]


def test_unavailable_model_returns_503_and_stores_nothing():
    with tmpdir() as d:
        ctx = make_ctx(d, bundle_dir=d + "/missing")
        assert not ctx.model.available
        try:
            ctx.scans.create("admin", validate_single({"features": benign_record()}, list(benign_record())))
        except ApiError as e:
            assert e.status == 503 and e.code == "model_unavailable"
        else:
            raise AssertionError("scored with no model")
        with ctx.db.connect() as c:
            assert c.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
        assert ctx.readiness()["ready"] is False


def test_logs_never_contain_feature_values_or_secrets():
    stream = io.StringIO()
    h = logging.StreamHandler(stream)
    h.setFormatter(JsonFormatter())
    root = logging.getLogger("ransomguard")
    root.handlers[:] = [h]
    root.setLevel(logging.DEBUG)
    with tmpdir() as d:
        ctx = make_ctx(d)
        rec = malware_like_record()
        setup_and_login(ctx)
        out = _scan(ctx, rec, sample_id="abc")
    text = stream.getvalue()
    assert out["id"] in text  # we do log the scan id and verdict
    for v in list(rec.values())[:20]:
        assert f'"{v}"' not in text and f": {v}," not in text
    assert "correct horse" not in text
    root.handlers[:] = []


def test_readiness_ok_with_real_bundle():
    with tmpdir() as d:
        r = make_ctx(d).readiness()
        assert r == {"ready": True, "database": True, "model": True, "model_status": "ok"}
