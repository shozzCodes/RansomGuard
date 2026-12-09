import json

from backend.app.batches import sanitize_filename
from backend.app.csvio import MAX_ROW_ERRORS, parse_csv
from backend.app.errors import ApiError
from backend.app.scans import HistoryQuery
from backend.tests.helpers import (FakeClock, benign_record, make_ctx, malware_like_record, ref_features,
                                   tmpdir)

COLS = list(benign_record())


def csv_bytes(rows, header=None, sample_ids=None, sep=",", bom=False, extra_cols=()):
    head = list(header if header is not None else COLS)
    lines = [sep.join((["sample_id"] if sample_ids else []) + head + list(extra_cols))]
    for i, r in enumerate(rows):
        cells = [str(r[c]) if c in r else "" for c in head]
        lines.append(sep.join(([sample_ids[i]] if sample_ids else []) + cells + ["x"] * len(extra_cols)))
    return (("\ufeff" if bom else "") + "\n".join(lines) + "\n").encode()


def _code(fn, *a, **k):
    try:
        fn(*a, **k)
    except ApiError as e:
        return e
    raise AssertionError("expected ApiError")


# ---------------------------------------------------------------------------- parsing
def test_parse_valid_with_bom_reordered_columns_and_sample_ids():
    rows = [benign_record(), malware_like_record()]
    p = parse_csv(csv_bytes(rows, header=list(reversed(COLS)), sample_ids=["a-1", "b-2"], bom=True), COLS, 10)
    assert [r[1] for r in p.rows] == ["a-1", "b-2"] and p.errors_total == 0
    assert [r[0] for r in p.rows] == [2, 3]  # line numbers count the header as line 1
    assert p.rows[0][2][COLS[0]] == benign_record()[COLS[0]]


def test_category_and_class_columns_are_ignored_with_notice():
    data = csv_bytes([benign_record()], extra_cols=())
    head, body = data.decode().split("\n", 1)
    data = (head + ",Category,Class\n" + body.strip() + ",Benign,Benign\n").encode()
    p = parse_csv(data, COLS, 10)
    assert len(p.rows) == 1 and len(p.notices) == 2


def test_structural_errors_are_400_with_details():
    ok = [benign_record()]
    e = _code(parse_csv, csv_bytes(ok, header=COLS[1:]), COLS, 10)
    assert e.code == "invalid_columns" and e.details["missing"] == [COLS[0]]
    e = _code(parse_csv, csv_bytes(ok, extra_cols=("evil",)), COLS, 10)
    assert e.code == "invalid_columns" and e.details["unexpected"] == ["evil"]
    dup = csv_bytes(ok).decode().replace(COLS[1], COLS[0], 1).encode()
    assert _code(parse_csv, dup, COLS, 10).code == "invalid_columns"
    assert _code(parse_csv, b"", COLS, 10).code == "empty_file"
    assert _code(parse_csv, b"   \n\n", COLS, 10).code == "empty_file"
    assert _code(parse_csv, (",".join(COLS) + "\n").encode(), COLS, 10).code == "empty_file"
    assert _code(parse_csv, b"MZ\x90\x00\x03\x00\x00\x00", COLS, 10).code == "not_text"
    assert _code(parse_csv, b"\xff\xfe\xfa abc,def\n1,2\n", COLS, 10).code == "invalid_encoding"
    assert _code(parse_csv, csv_bytes(ok, sep=";"), COLS, 10).code == "invalid_csv"


def test_row_limit():
    rows = [benign_record()] * 6
    e = _code(parse_csv, csv_bytes(rows), COLS, 5)
    assert e.status == 413 and e.code == "too_many_rows"
    assert len(parse_csv(csv_bytes(rows), COLS, 6).rows) == 6


def test_bad_rows_are_isolated_not_fatal():
    good = benign_record()
    cases = {
        "nan": {**good, COLS[0]: "nan"}, "inf": {**good, COLS[1]: "inf"}, "text": {**good, COLS[2]: "abc"},
        "huge": {**good, COLS[3]: "1e30"}, "empty": {k: v for k, v in good.items() if k != COLS[4]},
    }
    rows = [good, *cases.values(), good]
    p = parse_csv(csv_bytes(rows), COLS, 100)
    assert len(p.rows) == 2 and p.errors_total == 5
    assert {e[1] for e in p.errors} == {"invalid_value"}
    assert [e[0] for e in p.errors] == [3, 4, 5, 6, 7]  # exact line numbers
    assert p.errors[0][3] == [COLS[0]]


def test_wrong_field_count_blank_lines_and_bad_sample_id():
    data = csv_bytes([benign_record()] * 2, sample_ids=["ok", "<script>"]).decode()
    lines = data.strip().split("\n")
    data = "\n".join([lines[0], lines[1], "", lines[2], "1,2,3"]).encode()
    p = parse_csv(data, COLS, 100)
    assert len(p.rows) == 1 and {e[1] for e in p.errors} == {"invalid_sample_id", "wrong_field_count"}


def test_error_list_is_capped_but_total_is_exact():
    bad = {**benign_record(), COLS[0]: "x"}
    n = MAX_ROW_ERRORS + 50
    p = parse_csv(csv_bytes([bad] * n), COLS, n + 10)
    assert p.errors_total == n and len(p.errors) == MAX_ROW_ERRORS


def test_filename_sanitising():
    assert sanitize_filename("../../etc/passwd.csv") == "passwd.csv"
    assert sanitize_filename("C:\\Users\\me\\scan (1).csv") == "scan (1).csv"
    assert sanitize_filename("=HYPERLINK(1).csv") == "_HYPERLINK(1).csv"  # no leading formula character
    assert sanitize_filename("@SUM(1).csv").startswith("_") and sanitize_filename("+1.csv").startswith("_")
    assert sanitize_filename("-cmd.csv").startswith("_")
    assert sanitize_filename("") == "upload.csv" and sanitize_filename(None) == "upload.csv"
    assert len(sanitize_filename("a" * 500 + ".csv")) <= 100 and "<" not in sanitize_filename("<b>.csv")


# ---------------------------------------------------------------------------- service
def _submit(ctx, rows, **kw):
    return ctx.batches.submit("admin", kw.pop("filename", "scan.csv"), csv_bytes(rows, **kw), "1.1.1.1")


def test_batch_lifecycle_counts_results_and_progress():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        rows = [benign_record(), malware_like_record(), benign_record(), malware_like_record(), benign_record()]
        b = _submit(ctx, rows, sample_ids=[f"s{i}" for i in range(5)])
        assert b["status"] == "queued" and b["rows"]["total"] == 5 and b["progress"] == 0
        assert ctx.batches.run_pending() == 1
        done = ctx.batches.get(b["id"])
        assert done["status"] == "completed" and done["progress"] == 1.0
        assert done["counts"] == {"malware_like": 2, "review": 0, "low": 3}
        assert done["rows"] == {"total": 5, "scored": 5, "failed": 0}
        assert done["model_version"] == ctx.model.version and done["finished_at"]
        res = ctx.batches.results(b["id"], HistoryQuery(verdicts=("malware_like",)))
        assert res["total"] == 2 and all(i["batch_id"] == b["id"] for i in res["items"])
        assert {i["sample_id"] for i in res["items"]} == {"s1", "s3"}
        assert ctx.scans.list(HistoryQuery())["total"] == 5  # batch rows appear in history too


def test_partial_failure_keeps_good_rows_and_lists_errors():
    with tmpdir() as d:
        ctx = make_ctx(d)
        bad = {**benign_record(), COLS[0]: "oops"}
        b = _submit(ctx, [benign_record(), bad, malware_like_record(), bad])
        ctx.batches.run_pending()
        done = ctx.batches.get(b["id"])
        assert done["status"] == "completed" and done["rows"] == {"total": 4, "scored": 2, "failed": 2}
        errs = ctx.batches.errors(b["id"])
        assert errs["total"] == 2 and [e["line"] for e in errs["items"]] == [3, 5]
        assert errs["items"][0]["fields"] == [COLS[0]]


def test_scoring_exception_on_one_row_does_not_stop_batch():
    with tmpdir() as d:
        ctx = make_ctx(d)
        b = _submit(ctx, [benign_record()] * 4)
        real, calls = ctx.model.score_one, []

        def flaky(feats):
            calls.append(1)
            if len(calls) == 2:
                raise RuntimeError("boom")
            return real(feats)

        ctx.model.score_one = flaky
        ctx.batches.run_pending()
        done = ctx.batches.get(b["id"])
        assert done["status"] == "completed" and done["rows"]["scored"] == 3 and done["rows"]["failed"] == 1
        assert ctx.batches.errors(b["id"])["items"][0]["code"] == "scoring_failed"


def test_cancel_queued_batch_before_it_starts():
    with tmpdir() as d:
        ctx = make_ctx(d)
        b = _submit(ctx, [benign_record()] * 3)
        assert ctx.batches.cancel("admin", b["id"])["status"] == "cancelled"
        ctx.batches.run_pending()
        assert ctx.batches.get(b["id"])["status"] == "cancelled" and ctx.scans.list(HistoryQuery())["total"] == 0
        assert _code(ctx.batches.cancel, "admin", b["id"]).code == "not_cancellable"


def test_cancel_running_batch_stops_after_current_chunk_and_keeps_scored_rows():
    with tmpdir() as d:
        ctx = make_ctx(d)
        ctx.batches.chunk = 2
        b = _submit(ctx, [benign_record()] * 8)
        real, n = ctx.model.score_one, []

        def watch(feats):
            n.append(1)
            if len(n) == 3:  # during the second chunk
                assert ctx.batches.cancel("admin", b["id"])["status"] == "cancelling"
            return real(feats)

        ctx.model.score_one = watch
        ctx.batches.run_pending()
        done = ctx.batches.get(b["id"])
        assert done["status"] == "cancelled" and done["rows"]["scored"] == 4 and done["progress"] < 1
        assert ctx.scans.list(HistoryQuery(batch_id=b["id"]))["total"] == 4


def test_restart_marks_unfinished_batches_failed():
    with tmpdir() as d:
        ctx = make_ctx(d)
        queued = _submit(ctx, [benign_record()])
        ran = _submit(ctx, [benign_record()])
        ctx.batches.run_pending()  # processes `queued` first (FIFO)... both finish
        stuck = _submit(ctx, [benign_record()])  # still queued when the "process dies"
        again = make_ctx(d)  # simulated restart
        s = again.batches.get(stuck["id"])
        assert s["status"] == "failed" and "restart" in s["error"]
        assert again.batches.get(queued["id"])["status"] == "completed"
        assert again.batches.get(ran["id"])["status"] == "completed"


def test_queue_full_returns_429_and_leaves_no_batch_behind():
    with tmpdir() as d:
        ctx = make_ctx(d, batch_queue_size=1)
        _submit(ctx, [benign_record()])
        e = _code(_submit, ctx, [benign_record()])
        assert e.status == 429 and e.code == "queue_full" and e.headers["Retry-After"]
        assert ctx.batches.list()["total"] == 1


def test_invalid_upload_creates_no_batch():
    with tmpdir() as d:
        ctx = make_ctx(d)
        assert _code(ctx.batches.submit, "admin", "x.csv", b"MZ\x00\x00").code == "not_text"
        assert ctx.batches.list()["total"] == 0


def test_model_unavailable_blocks_upload():
    with tmpdir() as d:
        ctx = make_ctx(d, bundle_dir=d + "/missing")
        assert _code(ctx.batches.submit, "admin", "x.csv", b"a,b\n1,2\n").status == 503


def test_delete_batch_removes_its_scans_but_not_active_ones():
    with tmpdir() as d:
        ctx = make_ctx(d)
        a, b = _submit(ctx, [benign_record()] * 2), _submit(ctx, [malware_like_record()] * 3)
        assert _code(ctx.batches.delete, "admin", a["id"]).code == "batch_busy"
        ctx.batches.run_pending()
        ctx.batches.delete("admin", a["id"])
        assert ctx.scans.list(HistoryQuery())["total"] == 3 and _code(ctx.batches.get, a["id"]).status == 404
        assert ctx.batches.get(b["id"])["counts"]["malware_like"] == 3


def test_list_batches_newest_first_with_paging():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock, batch_queue_size=5)
        ids = []
        for _ in range(3):
            ids.append(_submit(ctx, [benign_record()])["id"])
            clock.advance(minutes=1)
        page = ctx.batches.list(limit=2)
        assert [i["id"] for i in page["items"]] == [ids[2], ids[1]] and page["has_more"]
        assert _code(ctx.batches.list, limit=0).code == "invalid_query"


def test_privacy_setting_applies_to_batches_and_logs_hide_values():
    import io
    import logging

    from backend.app.logging_setup import JsonFormatter
    stream = io.StringIO()
    h = logging.StreamHandler(stream)
    h.setFormatter(JsonFormatter())
    root = logging.getLogger("ransomguard")
    root.handlers[:] = [h]
    root.setLevel(logging.DEBUG)
    with tmpdir() as d:
        ctx = make_ctx(d, store_features=False)
        rec = malware_like_record()
        b = _submit(ctx, [rec], filename="patient-secret-name.csv")
        ctx.batches.run_pending()
        row = ctx.scans.list(HistoryQuery(batch_id=b["id"]))["items"][0]
        assert ctx.scans.get(row["id"])["features"] is None
    text = stream.getvalue()
    root.handlers[:] = []
    assert b["id"] in text and "patient-secret-name" not in text
    assert json.dumps(ref_features()[COLS[0]]["max"]) not in text
