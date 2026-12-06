import csv
import io
import re

from pypdf import PdfReader

from backend.app.errors import ApiError
from backend.app.ingest import validate_single
from backend.app.reports import csv_safe
from backend.app.scans import HistoryQuery
from backend.tests.helpers import FakeClock, benign_record, make_ctx, malware_like_record, tmpdir
from backend.tests.test_batches import csv_bytes


def _mk(ctx, rec, sample_id=None):
    p = {"features": rec, **({"sample_id": sample_id} if sample_id else {})}
    return ctx.scans.create("admin", validate_single(p, ctx.model.cols), "1.1.1.1")


def _text(pdf: bytes) -> str:
    return re.sub(r"\s+", " ", " ".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages))


def _rows(data: bytes) -> list[list[str]]:
    assert data.startswith(b"\xef\xbb\xbf")  # BOM so spreadsheets read UTF-8
    return list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))


# ---------------------------------------------------------------------------- formula injection
def test_csv_safe_neutralises_formula_triggers_only_for_text():
    for danger in ("=1+1", "+cmd", "-cmd", "@SUM(1)", "\t=x", "\r=x", "\n=x", " =1+1", "  @x"):
        assert csv_safe(danger) == "'" + danger, repr(danger)
    for fine in ("host-1", "a=b", "1+1", "x@y", "", "Malware-like profile"):
        assert csv_safe(fine) == fine
    assert csv_safe(-3.5) == -3.5 and csv_safe(0) == 0 and csv_safe(None) == ""  # numbers stay numbers


def test_history_csv_neutralises_user_text_and_keeps_numbers_numeric():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        clock = ctx.scans.clock
        _mk(ctx, malware_like_record(), "@cmd-run")
        clock.advance(minutes=1)
        _mk(ctx, benign_record(), "-1x")
        data, name = ctx.reports.history_csv("admin", HistoryQuery(sort="oldest"), "1.1.1.1")
        rows = _rows(data)
        assert rows[0][:3] == ["scan_id", "scanned_at", "sample_id"] and name.endswith(".csv")
        assert [r[2] for r in rows[1:]] == ["'@cmd-run", "'-1x"]
        assert float(rows[2][6]) < 0  # a negative score is still a plain number, not prefixed
        assert not any(c.startswith(("=", "+", "@")) for r in rows for c in r)
        assert "features" not in " ".join(rows[0])


def test_batch_csv_contains_scored_rows_only_ranked_by_score():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        bad = {**benign_record(), list(benign_record())[0]: "x"}
        b = ctx.batches.submit("admin", "f.csv", csv_bytes([benign_record(), malware_like_record(), bad],
                                                              sample_ids=["a", "b", "c"]))
        ctx.batches.run_pending()
        rows = _rows(ctx.reports.batch_csv("admin", b["id"])[0])
        assert len(rows) == 3 and [r[1] for r in rows[1:]] == ["b", "a"]  # failed row absent, highest first


# ---------------------------------------------------------------------------- PDFs
def test_scan_pdf_is_valid_and_complete_for_malware_like():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        s = _mk(ctx, malware_like_record(), "host-17")
        pdf, name = ctx.reports.scan_pdf("admin", s["id"], "1.1.1.1")
        assert pdf.startswith(b"%PDF") and name == f"ransomguard-scan-{s['id'][:8]}.pdf"
        r = PdfReader(io.BytesIO(pdf))
        assert len(r.pages) == 1 and r.metadata.title.startswith("RansomGuard scan")
        t = _text(pdf)
        for must in ("Malware-like profile", "host-17", s["id"], "0.1.0", "Features that raised the score",
                     "Total services", "lower", "Limitations of this model", "not antivirus", "RG-"):
            assert must in t, must
        assert all(lim[:40] in t for lim in ctx.model.limitations[:2])


def test_scan_pdf_for_benign_has_no_suspicion_section_and_never_says_safe():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        s = _mk(ctx, benign_record())
        t = _text(ctx.reports.scan_pdf("admin", s["id"])[0])
        assert "No malware indicators found" in t and "Nothing pushed the score" in t
        assert "Features that raised the score" not in t and "more benign" in t
        low = re.sub(r"does not prove a system is clean or infected", "", t.lower())  # the disclaimer is allowed
        for banned in ("is safe", "is clean", "protected", "ransomware detected", "no threat"):
            assert banned not in low, banned


def test_scan_pdf_flags_unusual_input_and_privacy_note():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock(), store_features=False)
        rec = benign_record()
        for c in ctx.model.cols[:3]:
            rec[c] = ctx.model.hi[ctx.model.cols.index(c)] + 10_000
        t = _text(ctx.reports.scan_pdf("admin", _mk(ctx, rec)["id"])[0])
        assert "3 of 55 features were outside" in t and "extra caution" in t and "were not stored" in t


def test_batch_pdf_summary_ranking_and_truncation():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        bad = {**benign_record(), list(benign_record())[0]: "x"}
        rows = [malware_like_record()] * 130 + [benign_record()] * 20 + [bad]
        b = ctx.batches.submit("admin", "=evil(1).csv", csv_bytes(rows, sample_ids=[f"s{i}" for i in range(151)]))
        ctx.batches.run_pending()
        pdf, name = ctx.reports.batch_pdf("admin", b["id"])
        t = _text(pdf)
        assert name == f"ransomguard-batch-{b['id'][:8]}.pdf" and len(PdfReader(io.BytesIO(pdf)).pages) >= 3
        for must in ("130", "20", "86.7%", "13.3%", "30 more not shown", "Rows that could not be scored",
                     "_evil(1).csv", "1 row(s) were skipped"):
            assert must in t, must
        assert "=evil" not in t  # the sanitised file name, not the original


def test_batch_pdf_for_failed_batch_shows_error_and_missing_model_label_safe():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        b = ctx.batches.submit("admin", "x.csv", csv_bytes([benign_record()]))
        again = make_ctx(d, FakeClock())  # restart: batch becomes failed
        t = _text(again.reports.batch_pdf("admin", b["id"])[0])
        assert "failed" in t and "Interrupted by a restart" in t


def test_missing_targets_are_404_and_report_log_and_audit_are_written():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        for fn in (ctx.reports.scan_pdf, ctx.reports.batch_pdf, ctx.reports.batch_csv):
            try:
                fn("admin", "0" * 32)
            except ApiError as e:
                assert e.status == 404
            else:
                raise AssertionError("expected 404")
        s = _mk(ctx, benign_record())
        ctx.reports.scan_pdf("admin", s["id"])
        clock.advance(minutes=1)
        ctx.reports.history_csv("admin", HistoryQuery())
        lst = ctx.reports.list()
        assert lst["total"] == 2 and [i["kind"] for i in lst["items"]] == ["history_csv", "scan_pdf"]
        with ctx.db.connect() as c:
            assert c.execute("SELECT COUNT(*) FROM audit_log WHERE action='report_generated'").fetchone()[0] == 2
        try:
            ctx.reports.list(limit=0)
        except ApiError as e:
            assert e.code == "invalid_query"
