"""Security primitives: password hashing (scrypt), tokens, password policy, rate limiting, headers.

scrypt (stdlib) is an OWASP-recommended password KDF. Hashes carry their parameters so the cost can be
raised later (needs_rehash) or the algorithm swapped for Argon2 without breaking existing logins.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict, deque

MAX_PASSWORD_LEN = 128  # cap to avoid hashing-DoS with huge inputs
_MAXMEM = 256 * 1024 * 1024
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
_COMMON = {
    "password", "password1", "password123", "123456789012", "1234567890123", "qwertyuiop12",
    "qwertyuiopas", "letmein12345", "administrator", "admin1234567", "welcome12345", "iloveyou1234",
    "changeme1234", "passw0rd1234", "ransomguard", "ransomguard1", "ransomguard123",
}


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def hash_password(password: str, n: int = 2**15, r: int = 8, p: int = 3) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=_MAXMEM, dklen=32)
    return f"scrypt${n}${r}${p}${_b64(salt)}${_b64(dk)}"


def _parse(stored: str):
    algo, n, r, p, salt, dk = stored.split("$")
    if algo != "scrypt":
        raise ValueError("unsupported algorithm")
    return int(n), int(r), int(p), base64.b64decode(salt), base64.b64decode(dk)


def verify_password(password: str, stored: str) -> bool:
    if len(password) > MAX_PASSWORD_LEN:
        return False
    try:
        n, r, p, salt, expected = _parse(stored)
        dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=_MAXMEM,
                            dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


def needs_rehash(stored: str, n: int, r: int, p: int) -> bool:
    try:
        return _parse(stored)[:3] != (n, r, p)
    except (ValueError, TypeError):
        return True


def new_token() -> str:
    return secrets.token_urlsafe(32)  # 256 bits


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def validate_username(username: str) -> list[str]:
    return [] if _USERNAME_RE.match(username or "") else [
        "Username must be 3-32 characters: letters, digits, dot, underscore or hyphen."
    ]


def validate_password(password: str, username: str = "") -> list[str]:
    problems = []
    if len(password) < 12:
        problems.append("Use at least 12 characters.")
    if len(password) > MAX_PASSWORD_LEN:
        problems.append(f"Use at most {MAX_PASSWORD_LEN} characters.")
    if len(set(password)) < 5:
        problems.append("Use more different characters.")
    if password.lower() in _COMMON:
        problems.append("That password is too common.")
    if username and username.lower() in password.lower():
        problems.append("The password must not contain your username.")
    return problems


class RateLimiter:
    """In-memory sliding window per key. Good for one process; use a shared store if scaled out."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int, window_s: float = 60.0, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        q = self._hits[key]
        while q and q[0] <= now - window_s:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        if len(self._hits) > 10_000:  # bound memory
            for k in [k for k, v in self._hits.items() if not v][:5_000]:
                del self._hits[k]
        return True


def security_headers() -> dict[str, str]:
    """Headers for every API response (JSON only, so the CSP forbids everything)."""
    return {
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "no-store",
    }
