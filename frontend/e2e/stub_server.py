"""Test harness (NOT the product server): serves the built frontend and implements the /api/v1 routes the
frontend uses on top of the REAL backend core (auth, sessions, CSRF, scoring, explanations, dashboard...).
It needs no FastAPI, so the browser tests run anywhere Python and the repo run. Seeds demo data.
Usage: python frontend/e2e/stub_server.py [port] [seed|empty]"""

import json
import mimetypes
import random
import sys
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from backend.app.config import Settings  # noqa: E402
from backend.app.context import build_context  # noqa: E402
from backend.app.errors import ApiError, not_found  # noqa: E402
from backend.app.ingest import validate_single  # noqa: E402
from backend.tests.helpers import benign_record, malware_like_record  # noqa: E402

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
SEED = (sys.argv[2] if len(sys.argv) > 2 else "seed") == "seed"
STATIC = Path(__file__).resolve().parent / ".dist"
SESSION = "rg_session"


class OffsetClock:
    def __init__(self):
        self.offset = timedelta(0)

    def __call__(self):
        return datetime.now(UTC) + self.offset


clock = OffsetClock()
tmp = tempfile.mkdtemp()
settings = Settings(db_path=f"{tmp}/t.db", bundle_dir=str(ROOT / "artifacts" / "model"), scrypt_n=2**10, scrypt_p=1,
                    cookie_secure=False, frontend_origin=f"http://localhost:{PORT}", max_batch_rows=1000)
ctx = build_context(settings, clock)


def review_record():
    base, ext = benign_record(), malware_like_record()
    for i in range(4001):
        t = i / 4000
        rec = {c: base[c] + t * (ext[c] - base[c]) for c in ctx.model.cols}
        if ctx.model.score_one(rec).verdict_key == "review":
            return rec
    raise SystemExit("no review-band record found")


def seed():
    rng = random.Random(7)
    base, ext, rev = benign_record(), malware_like_record(), review_record()
    cols = ctx.model.cols
    lo = dict(zip(cols, ctx.model.lo)); hi = dict(zip(cols, ctx.model.hi))
    for day in range(29, -1, -1):
        for _ in range(rng.randint(0, 6)):
            clock.offset = -timedelta(days=day, hours=rng.randint(0, 5), minutes=rng.randint(0, 59))
            r = rng.random()
            if r < 0.13:
                rec = {c: min(max(ext[c] * rng.uniform(0.9, 1.0), lo[c]), hi[c]) for c in cols}
            elif r < 0.19:
                rec = rev
            else:
                rec = {c: min(max(base[c] * rng.uniform(0.93, 1.07), lo[c]), hi[c]) for c in cols}  # stay inside the training range
            ctx.scans.create("admin", validate_single({"features": rec, "sample_id": f"host-{rng.randint(1, 40):02d}"}, cols))
    clock.offset = timedelta(0)
    odd = dict(base)
    for c in cols[:4]:
        odd[c] = ctx.model.hi[cols.index(c)] + 5000
    ctx.scans.create("admin", validate_single({"features": odd, "sample_id": "odd-capture"}, cols))
    with ctx.db.connect() as con:  # a batch that is still running, for the dashboard panel
        con.execute("INSERT INTO batches (id, created_at, filename, status, rows_total, rows_done, rows_failed, started_at, model_version) "
                    "VALUES (?,?,?,?,?,?,?,?,?)", (uuid.uuid4().hex, clock().isoformat(timespec="seconds"), "quarterly-sweep.csv",
                                                    "running", 400, 168, 3, clock().isoformat(timespec="seconds"), ctx.model.version))
        con.execute("INSERT INTO batches (id, created_at, filename, status, rows_total, rows_done, rows_failed, finished_at, model_version) "
                    "VALUES (?,?,?,?,?,?,?,?,?)", (uuid.uuid4().hex, (clock() - timedelta(hours=20)).isoformat(timespec="seconds"), "weekly scan (final).csv",
                                                    "completed", 120, 119, 1, (clock() - timedelta(hours=20)).isoformat(timespec="seconds"), ctx.model.version))


if SEED:
    seed()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    # ------------------------------------------------------------ plumbing
    def _send(self, status, body=b"", ctype="application/json", headers=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Request-ID", uuid.uuid4().hex)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, status, obj, headers=None):
        self._send(status, json.dumps(obj).encode(), headers=headers)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            raise ApiError(400, "invalid_request", "The request body is not valid JSON.") from None

    def _token(self):
        c = SimpleCookie(self.headers.get("Cookie") or "")
        return c[SESSION].value if SESSION in c else None

    def _origin_ok(self):
        o = self.headers.get("Origin")
        if o and o not in (settings.frontend_origin, f"http://{self.headers.get('Host')}"):
            raise ApiError(403, "csrf_failed", "Cross-origin request blocked.")

    def _session(self, unsafe=False):
        s = ctx.auth.authenticate(self._token())
        if unsafe:
            self._origin_ok()
            ctx.auth.verify_csrf(s, self.headers.get("X-CSRF-Token"))
        return s

    def _ip(self):
        return self.client_address[0]

    # ------------------------------------------------------------ dispatch
    def do_GET(self): self._route("GET")
    def do_POST(self): self._route("POST")
    def do_PUT(self): self._route("PUT")
    def do_DELETE(self): self._route("DELETE")

    def _route(self, method):
        path, _, qs = self.path.partition("?")
        if not path.startswith("/api/v1"):
            return self._static(path)
        q = {k: v[0] for k, v in parse_qs(qs).items()}
        try:
            self._api(method, path[len("/api/v1"):], q)
        except ApiError as e:
            self._json(e.status, e.body(), e.headers)

    def _api(self, m, p, q):
        if m == "GET" and p == "/health": return self._json(200, {"status": "ok"})
        if m == "GET" and p == "/ready":
            r = ctx.readiness()
            return self._json(200 if r["ready"] else 503, {"ready": r["ready"], "database": r["database"], "model": r["model"]})
        if m == "GET" and p == "/auth/status": return self._json(200, {"setup_required": ctx.auth.setup_required()})
        if m == "POST" and p == "/auth/setup":
            self._origin_ok()
            b = self._body() or {}
            return self._json(201, ctx.auth.setup(b.get("username", ""), b.get("password", ""), self._ip()))
        if m == "POST" and p == "/auth/login":
            self._origin_ok()
            b = self._body() or {}
            tok, s = ctx.auth.login(b.get("username", ""), b.get("password", ""), self._ip())
            return self._json(200, {"user": {"username": s.username}, "csrf_token": s.csrf_token, "expires_at": s.expires_at},
                              {"Set-Cookie": f"{SESSION}={tok}; HttpOnly; SameSite=Strict; Path=/"})
        if m == "GET" and p == "/auth/me":
            s = self._session()
            return self._json(200, {"user": {"username": s.username}, "csrf_token": s.csrf_token, "expires_at": s.expires_at})
        if m == "POST" and p == "/auth/logout":
            s = self._session(True)
            ctx.auth.logout(s, self._ip())
            return self._send(204, headers={"Set-Cookie": f"{SESSION}=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"})
        if m == "GET" and p == "/model": self._session(); return self._json(200, ctx.model.info())
        if m == "GET" and p == "/features": self._session(); return self._json(200, ctx.model.feature_catalog())
        if m == "GET" and p == "/template.csv":
            self._session()
            return self._send(200, (",".join(["sample_id", *ctx.model.cols]) + "\n").encode(), "text/csv")
        if m == "GET" and p == "/dashboard/summary":
            self._session()
            return self._json(200, ctx.dashboard.summary(int(q.get("days", 30))))
        if m == "GET" and p == "/settings": self._session(); return self._json(200, ctx.app_settings.public())
        if m == "PUT" and p == "/settings":
            s = self._session(True)
            return self._json(200, ctx.app_settings.update(s.username, self._body() or {}, self._ip()))
        if m == "POST" and p == "/scans":
            s = self._session(True)
            rec = validate_single(self._body(), ctx.model.cols)
            return self._json(201, ctx.scans.create(s.username, rec, self._ip()))
        if p.startswith("/scans/"):
            sid = p.split("/")[2]
            if m == "GET": self._session(); return self._json(200, ctx.scans.get(sid))
            if m == "DELETE":
                s = self._session(True)
                ctx.scans.delete(s.username, sid, self._ip())
                return self._send(204)
        if m == "GET" and p.startswith("/reports/scans/") and p.endswith(".pdf"):
            s = self._session()
            data, name = ctx.reports.scan_pdf(s.username, p.split("/")[3][:-4], self._ip())
            return self._send(200, data, "application/pdf", {"Content-Disposition": f'attachment; filename="{name}"'})
        raise not_found("Endpoint")

    def _static(self, path):
        rel = unquote(path).lstrip("/") or "index.html"
        f = (STATIC / rel).resolve()
        if not str(f).startswith(str(STATIC)) or not f.is_file():
            f = STATIC / "index.html"  # single-page app fallback
        ctype = mimetypes.guess_type(str(f))[0] or "application/octet-stream"
        if f.suffix == ".woff":
            ctype = "font/woff"
        self._send(200, f.read_bytes(), ctype)


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
