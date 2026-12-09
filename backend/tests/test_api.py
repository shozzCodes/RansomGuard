"""HTTP-layer tests. They need FastAPI + httpx (requirements-dev.txt) and are skipped without them.

NOTE: written in a sandbox where these packages could not be installed, so this file has NOT been
executed yet. Run `make test` after `pip install -r requirements-dev.txt` and report any failure.
"""

import unittest

from backend.tests.helpers import GOOD_PW, benign_record, fast_settings, malware_like_record, tmpdir

ORIGIN = "http://localhost:5173"


def _client(tmp, **over):
    try:
        from fastapi.testclient import TestClient
    except ImportError:
        raise unittest.SkipTest("fastapi/httpx not installed") from None
    from backend.app.main import create_app

    return TestClient(create_app(fast_settings(tmp, **over)))


def _login(c):
    assert c.get("/api/v1/auth/status").json() == {"setup_required": True}
    r = c.post("/api/v1/auth/setup", json={"username": "admin", "password": GOOD_PW})
    assert r.status_code == 201
    r = c.post("/api/v1/auth/login", json={"username": "admin", "password": GOOD_PW})
    assert r.status_code == 200
    return {"X-CSRF-Token": r.json()["csrf_token"], "Origin": ORIGIN}


def test_full_flow_setup_login_scan_get_delete_logout():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        assert c.get("/api/v1/auth/me").json()["user"]["username"] == "admin"
        r = c.post("/api/v1/scans", json={"features": malware_like_record(), "sample_id": "h1"}, headers=h)
        assert r.status_code == 201 and r.json()["verdict"]["label"] == "Malware-like profile"
        sid = r.json()["id"]
        assert c.get(f"/api/v1/scans/{sid}").json()["sample_id"] == "h1"
        assert c.delete(f"/api/v1/scans/{sid}", headers=h).status_code == 204
        assert c.get(f"/api/v1/scans/{sid}").status_code == 404
        assert c.post("/api/v1/auth/logout", headers=h).status_code == 204
        assert c.get("/api/v1/auth/me").status_code == 401


def test_unauthenticated_access_is_refused_with_stable_error_shape():
    with tmpdir() as d:
        c = _client(d)
        for method, url in (("get", "/api/v1/model"), ("get", "/api/v1/auth/me"),
                            ("get", "/api/v1/template.csv"), ("get", "/api/v1/scans/" + "a" * 32)):
            r = getattr(c, method)(url)
            assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized"
            assert r.json()["error"]["request_id"]


def test_csrf_token_and_origin_are_enforced_on_unsafe_methods():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        body = {"features": benign_record()}
        assert c.post("/api/v1/scans", json=body).json()["error"]["code"] == "csrf_failed"
        assert c.post("/api/v1/scans", json=body, headers={"X-CSRF-Token": "wrong"}).status_code == 403
        evil = {**h, "Origin": "https://evil.example"}
        assert c.post("/api/v1/scans", json=body, headers=evil).status_code == 403
        assert c.post("/api/v1/scans", json=body, headers=h).status_code == 201


def test_session_cookie_flags_and_security_headers():
    with tmpdir() as d:
        c = _client(d, cookie_secure=True)
        c.post("/api/v1/auth/setup", json={"username": "admin", "password": GOOD_PW})
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": GOOD_PW})
        sc = r.headers["set-cookie"].lower()
        assert "httponly" in sc and "samesite=strict" in sc and "secure" in sc and "__host-rg_session" in sc
        for k in ("content-security-policy", "x-content-type-options", "referrer-policy", "x-request-id"):
            assert k in r.headers
        assert r.headers["cache-control"] == "no-store"


def test_validation_errors_never_echo_submitted_values():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        rec = benign_record()
        first = next(iter(rec))
        rec[first] = "SECRETVALUE123"
        r = c.post("/api/v1/scans", json={"features": rec}, headers=h)
        assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_value"
        assert "SECRETVALUE123" not in r.text
        r = c.post("/api/v1/scans", content=b"{not json SECRETVALUE123", headers={**h, "Content-Type": "application/json"})
        assert r.status_code == 400 and "SECRETVALUE123" not in r.text
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": 12345, "x": "SECRETVALUE123"})
        assert r.status_code == 400 and "SECRETVALUE123" not in r.text


def test_body_size_limit_and_unknown_routes():
    with tmpdir() as d:
        c = _client(d, max_json_bytes=2000)
        h = _login(c)
        r = c.post("/api/v1/scans", json={"features": {f"k{i}": 1 for i in range(500)}}, headers=h)
        assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
        assert c.get("/api/v1/nope").json()["error"]["code"] == "not_found"
        assert c.get("/api/v1/scans/not-a-valid-id").status_code in (401, 404)


def test_login_lockout_returns_429_with_retry_after():
    with tmpdir() as d:
        c = _client(d)
        c.post("/api/v1/auth/setup", json={"username": "admin", "password": GOOD_PW})
        for _ in range(5):
            assert c.post("/api/v1/auth/login", json={"username": "admin", "password": "bad password here"}).status_code == 401
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": GOOD_PW})
        assert r.status_code == 429 and int(r.headers["retry-after"]) > 0


def test_general_rate_limit_per_ip():
    with tmpdir() as d:
        c = _client(d, rate_limit_per_minute=5)
        codes = [c.get("/api/v1/health").status_code for _ in range(8)]
        assert codes[:5] == [200] * 5 and 429 in codes[5:]


def test_health_ready_model_template_and_docs_off():
    with tmpdir() as d:
        c = _client(d)
        assert c.get("/api/v1/health").json() == {"status": "ok"}
        assert c.get("/api/v1/ready").json() == {"ready": True, "database": True, "model": True}
        _login(c)
        info = c.get("/api/v1/model").json()
        assert info["available"] and "internal_evaluation" not in str(info)
        cat = c.get("/api/v1/features").json()
        assert len(cat["features"]) == 55 and cat["groups"][0] == "Processes"
        t = c.get("/api/v1/template.csv")
        assert t.headers["content-type"].startswith("text/csv") and t.text.startswith("sample_id,pslist.nproc")
        assert len(t.text.strip().split(",")) == 56
        assert c.get("/api/v1/docs").status_code == 404 and c.get("/api/v1/openapi.json").status_code == 200


def test_not_ready_when_model_missing():
    with tmpdir() as d:
        c = _client(d, bundle_dir=d + "/missing")
        r = c.get("/api/v1/ready")
        assert r.status_code == 503 and r.json()["model"] is False
        h = _login(c)
        assert c.post("/api/v1/scans", json={"features": benign_record()}, headers=h).status_code == 503


def test_password_change_signs_out_everywhere():
    with tmpdir() as d:
        c = _client(d)
        h = _login(c)
        new = "a brand new long passphrase"
        r = c.post("/api/v1/auth/change-password", json={"current_password": GOOD_PW, "new_password": new}, headers=h)
        assert r.status_code == 204 and c.get("/api/v1/auth/me").status_code == 401
        assert c.post("/api/v1/auth/login", json={"username": "admin", "password": new}).status_code == 200


def test_setup_is_one_time():
    with tmpdir() as d:
        c = _client(d)
        _login(c)
        r = c.post("/api/v1/auth/setup", json={"username": "evil", "password": GOOD_PW})
        assert r.status_code == 409 and r.json()["error"]["code"] == "setup_already_done"
