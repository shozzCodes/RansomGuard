from backend.app.errors import ApiError
from backend.app.ingest import validate_single
from backend.app.scans import MAX_BULK, parse_history_query
from backend.tests.helpers import FakeClock, benign_record, make_ctx, malware_like_record, tmpdir


def _mk(ctx, rec, sample_id=None):
    p = {"features": rec}
    if sample_id:
        p["sample_id"] = sample_id
    return ctx.scans.create("admin", validate_single(p, ctx.model.cols))["id"]


def _seed(ctx, clock):
    ids = {}
    for name, rec in ([("host-a", benign_record()), ("host_b", malware_like_record()),
                                      ("host-c", benign_record()), ("run-100", malware_like_record())]):
        ids[name] = _mk(ctx, rec, name)
        clock.advance(hours=12)
    return ids


def _q(**kw):
    return parse_history_query({k: (str(v) if v is not None else None) for k, v in kw.items()})


def test_list_sort_and_pagination():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        ids = _seed(ctx, clock)
        newest = ctx.scans.list(_q())
        assert newest["total"] == 4 and newest["items"][0]["id"] == ids["run-100"]
        assert ctx.scans.list(_q(sort="oldest"))["items"][0]["id"] == ids["host-a"]
        top = ctx.scans.list(_q(sort="score_desc"))["items"]
        assert top[0]["score"]["logit"] >= top[-1]["score"]["logit"]
        p1, p2 = ctx.scans.list(_q(limit=3)), ctx.scans.list(_q(limit=3, offset=3))
        assert len(p1["items"]) == 3 and p1["has_more"] and len(p2["items"]) == 1 and not p2["has_more"]
        assert not ({i["id"] for i in p1["items"]} & {i["id"] for i in p2["items"]})


def test_filters_verdict_text_and_dates():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        ids = _seed(ctx, clock)
        assert ctx.scans.list(_q(verdict="malware_like"))["total"] == 2
        assert ctx.scans.list(_q(verdict="low,review"))["total"] == 2
        assert [i["sample_id"] for i in ctx.scans.list(_q(q="host-a"))["items"]] == ["host-a"]
        assert ctx.scans.list(_q(q=ids["host_b"][:8]))["total"] == 1  # id prefix
        assert ctx.scans.list(_q(date_from="2026-01-02", date_to="2026-01-02"))["total"] == 2
        assert ctx.scans.list(_q(date_to="2026-01-01"))["total"] == 1  # end day is inclusive (host-a, 12:00)
        assert ctx.scans.list(_q(date_to="2026-01-02"))["total"] == 3
        assert ctx.scans.list(_q(date_from="2027-01-01"))["total"] == 0


def test_like_wildcards_in_search_are_literal():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        _seed(ctx, clock)
        # if % or _ acted as wildcards these searches would match every row
        assert ctx.scans.list(_q(q="%"))["total"] == 0
        assert ctx.scans.list(_q(q="_"))["total"] == 1  # only "host_b" contains a literal underscore
        assert ctx.scans.list(_q(q="h%t"))["total"] == 0
        assert ctx.scans.list(_q(q="host_"))["total"] == 1
        assert ctx.scans.list(_q(q="' OR 1=1 --"))["total"] == 0


def test_invalid_queries_rejected():
    for bad in ({"verdict": "bogus"}, {"batch_id": "xyz"}, {"q": "x" * 65}, {"date_from": "2026-13-45"},
                {"sort": "random; DROP TABLE scans"}, {"limit": "0"}, {"limit": "201"}, {"offset": "-1"},
                {"limit": "abc"}):
        try:
            parse_history_query(bad)
        except ApiError as e:
            assert e.code == "invalid_query", bad
        else:
            raise AssertionError(f"accepted {bad}")


def test_bulk_delete_validates_and_counts():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        ids = _seed(ctx, clock)
        for bad in ([], "x", ["nothex"], [123], ["a" * 32] * (MAX_BULK + 1)):
            try:
                ctx.scans.delete_many("admin", bad)
            except ApiError as e:
                assert e.status == 400
            else:
                raise AssertionError("accepted")
        n = ctx.scans.delete_many("admin", [ids["host-a"], ids["host-c"], "0" * 32])
        assert n == 2 and ctx.scans.list(_q())["total"] == 2


def test_wipe_all_keeps_accounts_and_audit_trail():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        ctx.auth.setup("admin", "correct horse battery staple", "1.1.1.1")
        _seed(ctx, clock)
        out = ctx.scans.wipe_all("admin", "1.1.1.1")
        assert out["scans_deleted"] == 4 and ctx.scans.list(_q())["total"] == 0
        assert not ctx.auth.setup_required()
        with ctx.db.connect() as c:
            assert c.execute("SELECT COUNT(*) FROM audit_log WHERE action='data_wiped'").fetchone()[0] == 1


def test_export_rows_have_no_feature_values_and_are_capped_by_filter():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        _seed(ctx, clock)
        rows = list(ctx.scans.iter_export(_q(verdict="low")))
        assert len(rows) == 2 and all("features" not in r for r in rows)
