"""Single-admin authentication: setup, login, sessions, CSRF, password change, audit trail."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from backend.app import security as sec
from backend.app.config import Settings
from backend.app.db import Database
from backend.app.errors import ApiError, bad_request, rate_limited, unauthorized
from backend.app.logging_setup import get_logger, log

logger = get_logger("auth")
Clock = Callable[[], datetime]


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


@dataclass
class Session:
    id: int
    user_id: int
    username: str
    csrf_token: str
    expires_at: str


def audit(con, clock: Clock, actor: str | None, action: str, target: str | None = None,
          ip: str | None = None, detail: str | None = None) -> None:
    con.execute("INSERT INTO audit_log (ts, actor, action, target, ip, detail) VALUES (?,?,?,?,?,?)",
                (iso(clock()), actor, action, target, ip, detail))


class AuthService:
    def __init__(self, db: Database, settings: Settings, clock: Clock = utcnow) -> None:
        self.db, self.s, self.clock = db, settings, clock
        self._dummy = sec.hash_password("dummy-password-for-timing", settings.scrypt_n,
                                        settings.scrypt_r, settings.scrypt_p)

    # ------------------------------------------------------------------ setup
    def setup_required(self) -> bool:
        with self.db.connect() as con:
            return con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

    def setup(self, username: str, password: str, ip: str | None) -> dict:
        username = (username or "").strip().lower()
        problems = sec.validate_username(username) + sec.validate_password(password, username)
        if problems:
            raise bad_request("weak_password" if not sec.validate_username(username) else "invalid_username",
                              "Please choose a different username or password.", problems=problems)
        pw = sec.hash_password(password, self.s.scrypt_n, self.s.scrypt_r, self.s.scrypt_p)
        now = iso(self.clock())
        try:
            with self.db.connect() as con:
                con.execute("INSERT INTO users (id, username, password_hash, created_at, "
                            "password_changed_at) VALUES (1, ?, ?, ?, ?)", (username, pw, now, now))
                audit(con, self.clock, username, "setup", ip=ip)
        except sqlite3.IntegrityError:
            raise ApiError(409, "setup_already_done", "An administrator account already exists.") from None
        log(logger, "admin account created")
        return {"username": username}

    # ------------------------------------------------------------------ login throttling
    def _lock_seconds(self, con, ip: str, username: str) -> int:
        """Seconds until a lock expires, 0 if not locked. Counts failures since the last success."""
        now = self.clock()
        start = now - timedelta(minutes=self.s.login_window_minutes)
        worst = 0
        for col, val, limit in (("ip", ip, self.s.login_max_failures_ip),
                                ("username", username, self.s.login_max_failures_user)):
            last_ok = con.execute(f"SELECT MAX(ts) FROM login_attempts WHERE {col}=? AND success=1",
                                  (val,)).fetchone()[0]
            since = max(iso(start), last_ok) if last_ok else iso(start)
            rows = con.execute(f"SELECT ts FROM login_attempts WHERE {col}=? AND success=0 AND ts>? "
                               "ORDER BY ts", (val, since)).fetchall()
            if len(rows) >= limit:
                oldest = datetime.fromisoformat(rows[-limit]["ts"])
                wait = int((oldest + timedelta(minutes=self.s.login_window_minutes) - now).total_seconds()) + 1
                worst = max(worst, wait)
        return max(worst, 0)

    def _attempt(self, con, ip: str, username: str, ok: bool) -> None:
        con.execute("INSERT INTO login_attempts (ts, ip, username, success) VALUES (?,?,?,?)",
                    (iso(self.clock()), ip, username, int(ok)))

    # ------------------------------------------------------------------ login / sessions
    def login(self, username: str, password: str, ip: str | None) -> tuple[str, Session]:
        ip = ip or "unknown"
        username = (username or "").strip().lower()[:64]
        password = password if isinstance(password, str) else ""
        with self.db.connect() as con:
            wait = self._lock_seconds(con, ip, username)
            if wait > 0:
                audit(con, self.clock, username, "login_blocked", ip=ip)
                raise rate_limited(wait)
            user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            stored = user["password_hash"] if user else self._dummy  # same work either way
            ok = sec.verify_password(password, stored) and user is not None
            self._attempt(con, ip, username, ok)
            if not ok:
                audit(con, self.clock, username, "login_failed", ip=ip)
        if not ok:
            raise unauthorized("Invalid username or password.")
        with self.db.connect() as con:
            if sec.needs_rehash(stored, self.s.scrypt_n, self.s.scrypt_r, self.s.scrypt_p):
                con.execute("UPDATE users SET password_hash=? WHERE id=?", (
                    sec.hash_password(password, self.s.scrypt_n, self.s.scrypt_r, self.s.scrypt_p), user["id"]))
            now = self.clock()
            con.execute("DELETE FROM sessions WHERE expires_at < ?", (iso(now),))
            token, csrf = sec.new_token(), sec.new_token()
            expires = now + timedelta(hours=self.s.session_absolute_hours)
            cur = con.execute("INSERT INTO sessions (token_hash, csrf_token, user_id, created_at, "
                              "last_seen_at, expires_at, ip) VALUES (?,?,?,?,?,?,?)",
                              (sec.token_hash(token), csrf, user["id"], iso(now), iso(now), iso(expires), ip))
            audit(con, self.clock, username, "login", ip=ip)
            return token, Session(cur.lastrowid, user["id"], username, csrf, iso(expires))

    def authenticate(self, token: str | None) -> Session:
        if not token or len(token) > 128:
            raise unauthorized()
        now = self.clock()
        with self.db.connect() as con:
            row = con.execute("SELECT s.*, u.username FROM sessions s JOIN users u ON u.id=s.user_id "
                              "WHERE s.token_hash=?", (sec.token_hash(token),)).fetchone()
            if not row:
                raise unauthorized()
            idle_limit = datetime.fromisoformat(row["last_seen_at"]) + timedelta(minutes=self.s.session_idle_minutes)
            expired = now >= datetime.fromisoformat(row["expires_at"]) or now >= idle_limit
            if expired:
                con.execute("DELETE FROM sessions WHERE id=?", (row["id"],))
            elif (now - datetime.fromisoformat(row["last_seen_at"])).total_seconds() > 60:
                con.execute("UPDATE sessions SET last_seen_at=? WHERE id=?", (iso(now), row["id"]))
        # raise only after the transaction committed, otherwise the delete would be rolled back
        if expired:
            raise unauthorized("Your session has expired. Please sign in again.")
        return Session(row["id"], row["user_id"], row["username"], row["csrf_token"], row["expires_at"])

    @staticmethod
    def verify_csrf(session: Session, header: str | None) -> None:
        if not header or not sec.constant_time_equal(header, session.csrf_token):
            raise ApiError(403, "csrf_failed", "Missing or invalid CSRF token.")

    def logout(self, session: Session, ip: str | None = None) -> None:
        with self.db.connect() as con:
            con.execute("DELETE FROM sessions WHERE id=?", (session.id,))
            audit(con, self.clock, session.username, "logout", ip=ip)

    def change_password(self, session: Session, current: str, new: str, ip: str | None) -> None:
        ip = ip or "unknown"
        with self.db.connect() as con:
            wait = self._lock_seconds(con, ip, session.username)
            if wait > 0:
                raise rate_limited(wait)
            user = con.execute("SELECT * FROM users WHERE id=?", (session.user_id,)).fetchone()
            ok = sec.verify_password(current if isinstance(current, str) else "", user["password_hash"])
            self._attempt(con, ip, session.username, ok)
            if not ok:
                audit(con, self.clock, session.username, "password_change_failed", ip=ip)
        if not ok:
            raise ApiError(403, "wrong_password", "The current password is incorrect.")
        problems = sec.validate_password(new, session.username)
        if new == current:
            problems.append("Choose a password different from the current one.")
        if problems:
            raise bad_request("weak_password", "Please choose a stronger password.", problems=problems)
        with self.db.connect() as con:
            con.execute("UPDATE users SET password_hash=?, password_changed_at=? WHERE id=?",
                        (sec.hash_password(new, self.s.scrypt_n, self.s.scrypt_r, self.s.scrypt_p),
                         iso(self.clock()), session.user_id))
            con.execute("DELETE FROM sessions WHERE user_id=?", (session.user_id,))  # sign out everywhere
            audit(con, self.clock, session.username, "password_changed", ip=ip)
