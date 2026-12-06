import hashlib

from backend.app import security as sec
from backend.app.errors import ApiError
from backend.tests.helpers import GOOD_PW, FakeClock, make_ctx, setup_and_login, tmpdir


def _code(fn, *a, **k):
    try:
        fn(*a, **k)
    except ApiError as e:
        return e
    raise AssertionError("expected ApiError")


def test_setup_once_only_and_normalises_username():
    with tmpdir() as d:
        ctx = make_ctx(d)
        assert ctx.auth.setup_required()
        assert ctx.auth.setup("  Admin ", GOOD_PW, "1.1.1.1") == {"username": "admin"}
        assert not ctx.auth.setup_required()
        assert _code(ctx.auth.setup, "other", GOOD_PW, "1.1.1.1").code == "setup_already_done"


def test_setup_rejects_weak_credentials():
    with tmpdir() as d:
        ctx = make_ctx(d)
        e = _code(ctx.auth.setup, "admin", "short", None)
        assert e.code == "weak_password" and e.details["problems"]
        assert _code(ctx.auth.setup, "a b", GOOD_PW, None).code == "invalid_username"
        assert ctx.auth.setup_required()  # nothing was created


def test_login_failure_is_generic_for_wrong_password_and_unknown_user():
    with tmpdir() as d:
        ctx = make_ctx(d)
        ctx.auth.setup("admin", GOOD_PW, "1.1.1.1")
        a = _code(ctx.auth.login, "admin", "wrong password here", "9.9.9.9")
        b = _code(ctx.auth.login, "nobody", "wrong password here", "9.9.9.8")
        assert (a.status, a.code, a.message) == (b.status, b.code, b.message) == (401, "unauthorized", a.message)


def test_password_is_verified_even_for_unknown_user(monkeypatch=None):
    with tmpdir() as d:
        ctx = make_ctx(d)
        ctx.auth.setup("admin", GOOD_PW, "1.1.1.1")
        calls = []
        real = sec.verify_password
        sec.verify_password = lambda p, h: calls.append(h) or real(p, h)
        try:
            _code(ctx.auth.login, "ghost", "whatever password", "5.5.5.5")
        finally:
            sec.verify_password = real
        assert len(calls) == 1  # same hashing work as for a real account


def test_session_token_is_never_stored_in_clear():
    with tmpdir() as d:
        ctx = make_ctx(d)
        token, s = setup_and_login(ctx)
        with ctx.db.connect() as c:
            row = c.execute("SELECT * FROM sessions").fetchone()
        assert token not in tuple(row) and row["token_hash"] == hashlib.sha256(token.encode()).hexdigest()
        assert ctx.auth.authenticate(token).username == "admin"


def test_ip_lockout_after_five_failures_even_with_correct_password_then_recovers():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        ctx.auth.setup("admin", GOOD_PW, "1.1.1.1")
        for _ in range(5):
            assert _code(ctx.auth.login, "admin", "bad password here", "7.7.7.7").status == 401
        e = _code(ctx.auth.login, "admin", GOOD_PW, "7.7.7.7")
        assert e.status == 429 and e.code == "rate_limited" and int(e.headers["Retry-After"]) > 0
        assert ctx.auth.login("admin", GOOD_PW, "8.8.8.8")  # another IP is not blocked by the IP rule
        clock.advance(minutes=16)
        assert ctx.auth.login("admin", GOOD_PW, "7.7.7.7")  # window passed


def test_username_lockout_across_many_ips():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        ctx.auth.setup("admin", GOOD_PW, "1.1.1.1")
        for i in range(10):
            _code(ctx.auth.login, "admin", "bad password here", f"10.0.0.{i}")
        assert _code(ctx.auth.login, "admin", GOOD_PW, "10.0.1.1").status == 429


def test_success_resets_failure_count():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        ctx.auth.setup("admin", GOOD_PW, "1.1.1.1")
        for _ in range(4):
            _code(ctx.auth.login, "admin", "bad password here", "7.7.7.7")
        ctx.auth.login("admin", GOOD_PW, "7.7.7.7")
        for _ in range(4):
            assert _code(ctx.auth.login, "admin", "bad password here", "7.7.7.7").status == 401


def test_idle_and_absolute_session_expiry():
    with tmpdir() as d:
        clock = FakeClock()
        ctx = make_ctx(d, clock)
        token, _ = setup_and_login(ctx)
        clock.advance(minutes=20)
        ctx.auth.authenticate(token)  # activity keeps the session alive
        clock.advance(minutes=29)
        ctx.auth.authenticate(token)
        clock.advance(minutes=31)  # idle too long
        assert _code(ctx.auth.authenticate, token).status == 401
        with ctx.db.connect() as c:
            assert c.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0

        token, _ = ctx.auth.login("admin", GOOD_PW, "1.2.3.4")
        for _ in range(26):  # active every 29 min, but the absolute limit (12 h) still applies
            clock.advance(minutes=29)
            try:
                ctx.auth.authenticate(token)
            except ApiError:
                break
        else:
            raise AssertionError("absolute expiry not enforced")
        assert _code(ctx.auth.authenticate, token).status == 401


def test_bad_tokens_rejected():
    with tmpdir() as d:
        ctx = make_ctx(d)
        setup_and_login(ctx)
        for t in (None, "", "x" * 500, "not-a-real-token"):
            assert _code(ctx.auth.authenticate, t).status == 401


def test_csrf_check():
    with tmpdir() as d:
        ctx = make_ctx(d)
        token, s = setup_and_login(ctx)
        ctx.auth.verify_csrf(s, s.csrf_token)
        for bad in (None, "", "wrong", s.csrf_token + "x"):
            assert _code(ctx.auth.verify_csrf, s, bad).code == "csrf_failed"


def test_logout_revokes_session():
    with tmpdir() as d:
        ctx = make_ctx(d)
        token, s = setup_and_login(ctx)
        ctx.auth.logout(s)
        assert _code(ctx.auth.authenticate, token).status == 401


def test_change_password_flow_revokes_all_sessions():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        token, s = setup_and_login(ctx)
        other, _ = ctx.auth.login("admin", GOOD_PW, "2.2.2.2")
        new = "a brand new long passphrase"
        assert _code(ctx.auth.change_password, s, "wrong current pw!!", new, "1.2.3.4").code == "wrong_password"
        assert _code(ctx.auth.change_password, s, GOOD_PW, "short", "1.2.3.4").code == "weak_password"
        assert _code(ctx.auth.change_password, s, GOOD_PW, GOOD_PW, "1.2.3.4").code == "weak_password"
        ctx.auth.change_password(s, GOOD_PW, new, "1.2.3.4")
        for t in (token, other):
            assert _code(ctx.auth.authenticate, t).status == 401
        assert _code(ctx.auth.login, "admin", GOOD_PW, "3.3.3.3").status == 401
        assert ctx.auth.login("admin", new, "3.3.3.3")


def test_audit_trail_records_events_without_secrets():
    with tmpdir() as d:
        ctx = make_ctx(d, FakeClock())
        ctx.auth.setup("admin", GOOD_PW, "1.1.1.1")
        _code(ctx.auth.login, "admin", "bad password here", "7.7.7.7")
        token, s = ctx.auth.login("admin", GOOD_PW, "7.7.7.7")
        ctx.auth.logout(s)
        with ctx.db.connect() as c:
            rows = c.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        assert [r["action"] for r in rows] == ["setup", "login_failed", "login", "logout"]
        blob = " ".join(str(tuple(r)) for r in rows)
        assert GOOD_PW not in blob and "bad password here" not in blob and token not in blob


def test_stored_hash_uses_configured_cost_and_upgrades_on_login():
    with tmpdir() as d:
        ctx = make_ctx(d)
        ctx.auth.setup("admin", GOOD_PW, "1.1.1.1")
        with ctx.db.connect() as c:  # simulate an older, cheaper hash
            c.execute("UPDATE users SET password_hash=?", (sec.hash_password(GOOD_PW, 2**9, 8, 1),))
        ctx.auth.login("admin", GOOD_PW, "1.1.1.1")
        with ctx.db.connect() as c:
            h = c.execute("SELECT password_hash FROM users").fetchone()[0]
        assert h.startswith(f"scrypt${ctx.settings.scrypt_n}$")
