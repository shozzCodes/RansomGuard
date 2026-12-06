"""HTTP tests for Phase 6 routes. Need FastAPI + httpx; skipped without them.

NOTE: written where those packages could not be installed, so this file has NOT been executed yet.
"""

import time

from backend.tests.helpers import benign_record, malware_like_record, tmpdir
from backend.tests.test_api import _client, _login
from backend.tests.test_batches import csv_bytes

CSV = ("scan.csv", None, "text/csv")


def _upload(c, h, rows, name="scan.csv", **kw):
    return c.post("/api/v1/batches", files={"file": (name, csv_bytes(rows, **kw), "text/csv")}, headers=h)


def _wait(c, bid, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        b = c.get(f"/api/v1/batches/{bid}").json()
        if b["status"] in ("completed", "failed", "cancelled"):
            return b
        time.sleep(0.1)
    raise AssertionError("batch did not finish in time")


def test_new_endpoints_require_authentication_and_csrf():
    with tmpdir() as d:
        c = _client(d)
        for url in ("/api/v1/scans", "/api/v1/batches", "/api/v1/dashboard/summary", "/api/v1/settings",
                    "/api/v1/reports", "/api/v1/exports/scans.csv"):
            assert c.get(url).status_code == 401, url
        h = _login(c)
        no_csrf = {"Origin": h["Origin"]}
        assert c.post("/api/v1/batches", files={"file": ("a.csv", b"x", "text/csv")}, headers=no_csrf).status_code == 403
        assert c.put("/api/v1/settings", json={"theme": "dark"}, headers=no_csrf).status_code == 403
        assert c.post("/api/v1/scans/delete", json={"ids": []}, headers=no_csrf).status_code == 403
        assert c.post("/api/v1/data/wipe", json={"confirm": "DELETE ALL DATA"}, headers=no_csrf).status_code == 403


def test_batch_upload_end_to_end_with_reports():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        bad = {**benign_record(), list(benign_record())[0]: "x"}
        r = _upload(c, h, [malware_like_record(), benign_record(), bad], sample_ids=["m1", "b1", "bad"])
        assert r.status_code == 202 and r.json()["status"] in ("queued", "running", "completed")
        bid = r.json()["id"]
        done = _wait(c, bid)
        assert done["status"] == "completed" and done["counts"]["malware_like"] == 1 and done["rows"]["failed"] == 1
        res = c.get(f"/api/v1/batches/{bid}/results?verdict=malware_like").json()
        assert res["total"] == 1 and res["items"][0]["sample_id"] == "m1"
        assert c.get(f"/api/v1/batches/{bid}/errors").json()["items"][0]["line"] == 4
        pdf = c.get(f"/api/v1/reports/batches/{bid}.pdf")
        assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF")
        assert "attachment" in pdf.headers["content-disposition"]
        csvr = c.get(f"/api/v1/reports/batches/{bid}.csv")
        assert csvr.headers["content-type"].startswith("text/csv") and b"m1" in csvr.content
        assert c.get("/api/v1/reports").json()["total"] == 2
        assert c.delete(f"/api/v1/batches/{bid}", headers=h).status_code == 204
        assert c.get(f"/api/v1/batches/{bid}").status_code == 404


def test_upload_validation():
    with tmpdir() as d:
        c = _client(d, max_upload_bytes=20_000)
        h = _login(c)
        assert c.post("/api/v1/batches", files={"file": ("a.txt", b"x", "text/plain")}, headers=h).json()["error"]["code"] == "invalid_file"
        r = c.post("/api/v1/batches", files={"file": ("a.csv", b"MZ\x90\x00\x00", "text/csv")}, headers=h)
        assert r.status_code == 400 and r.json()["error"]["code"] == "not_text"
        r = c.post("/api/v1/batches", files={"file": ("a.csv", b"a,b\n1,2\n", "text/csv")}, headers=h)
        assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_columns"
        r = c.post("/api/v1/batches", files={"file": ("a.csv", b"x" * 200_000, "text/csv")}, headers=h)
        assert r.status_code == 413
        assert c.get("/api/v1/batches").json()["total"] == 0  # nothing was created by any of these


def test_history_filters_bulk_delete_and_safe_csv_export():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        ids = [c.post("/api/v1/scans", json={"features": rec, "sample_id": sid}, headers=h).json()["id"]
               for rec, sid in ((malware_like_record(), "@cmd"), (benign_record(), "plain"), (benign_record(), "-x"))]
        assert c.get("/api/v1/scans?verdict=malware_like").json()["total"] == 1
        assert c.get("/api/v1/scans?q=plain").json()["items"][0]["sample_id"] == "plain"
        assert c.get("/api/v1/scans?verdict=nonsense").json()["error"]["code"] == "invalid_query"
        assert c.get("/api/v1/scans?limit=abc").status_code == 400
        exp = c.get("/api/v1/exports/scans.csv?sort=oldest")
        assert exp.status_code == 200 and b"'@cmd" in exp.content and b"'-x" in exp.content
        r = c.post("/api/v1/scans/delete", json={"ids": ids[:2]}, headers=h)
        assert r.json() == {"deleted": 2} and c.get("/api/v1/scans").json()["total"] == 1
        assert c.post("/api/v1/scans/delete", json={"ids": ["bad"]}, headers=h).status_code == 400


def test_scan_pdf_report_download():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        sid = c.post("/api/v1/scans", json={"features": malware_like_record()}, headers=h).json()["id"]
        r = c.get(f"/api/v1/reports/scans/{sid}.pdf")
        assert r.status_code == 200 and r.content.startswith(b"%PDF") and sid[:8] in r.headers["content-disposition"]
        assert c.get("/api/v1/reports/scans/" + "0" * 32 + ".pdf").status_code == 404


def test_settings_roundtrip_threshold_guard_and_reset():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        s = c.get("/api/v1/settings").json()
        lo, hi = s["threshold"]["allowed_range_logit"]
        assert s["settings"]["retention_days"] == 30 and s["threshold"]["override_active"] is False
        assert c.put("/api/v1/settings", json={"threshold_override_logit": hi + 1}, headers=h).status_code == 400
        assert c.put("/api/v1/settings", json={"bogus": 1}, headers=h).json()["error"]["code"] == "invalid_setting"
        r = c.put("/api/v1/settings", json={"theme": "dark", "threshold_override_logit": hi}, headers=h)
        assert r.status_code == 200 and r.json()["threshold"]["override_active"] is True
        assert c.get("/api/v1/model").json()["thresholds"]["override_active"] is True
        r = c.put("/api/v1/settings", json={"threshold_override_logit": None}, headers=h)
        assert r.json()["threshold"]["override_active"] is False and r.json()["settings"]["theme"] == "dark"


def test_dashboard_summary_and_wipe_confirmation():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        c.post("/api/v1/scans", json={"features": malware_like_record()}, headers=h)
        s = c.get("/api/v1/dashboard/summary?days=7").json()
        assert s["totals"]["all_time"] == 1 and len(s["trend"]) == 7 and s["model"]["ready"] is True
        assert c.get("/api/v1/dashboard/summary?days=0").status_code == 400
        assert c.get("/api/v1/dashboard/summary?days=x").status_code == 400
        assert c.post("/api/v1/data/wipe", json={"confirm": "yes"}, headers=h).json()["error"]["code"] == "confirmation_required"
        assert c.get("/api/v1/scans").json()["total"] == 1
        assert c.post("/api/v1/data/wipe", json={"confirm": "DELETE ALL DATA"}, headers=h).json()["scans_deleted"] == 1
        assert c.get("/api/v1/auth/me").status_code == 200  # the account survives a wipe
