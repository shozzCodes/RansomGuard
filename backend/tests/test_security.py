import time

from backend.app import security as sec


def test_hash_and_verify_roundtrip_with_unique_salts():
    a = sec.hash_password("a long enough passphrase", 2**10, 8, 1)
    b = sec.hash_password("a long enough passphrase", 2**10, 8, 1)
    assert a != b and sec.verify_password("a long enough passphrase", a)
    assert not sec.verify_password("wrong passphrase!!", a)
    assert "a long enough passphrase" not in a


def test_malformed_hash_and_oversized_password_fail_closed_and_fast():
    assert sec.verify_password("x", "garbage") is False
    assert sec.verify_password("x", "bcrypt$1$2$3$a$b") is False
    h = sec.hash_password("a long enough passphrase", 2**10, 8, 1)
    t = time.time()
    assert sec.verify_password("x" * 100_000, h) is False
    assert time.time() - t < 0.5  # rejected before hashing


def test_needs_rehash_when_cost_changes():
    h = sec.hash_password("a long enough passphrase", 2**10, 8, 1)
    assert not sec.needs_rehash(h, 2**10, 8, 1)
    assert sec.needs_rehash(h, 2**11, 8, 1) and sec.needs_rehash("junk", 2**10, 8, 1)


def test_password_policy():
    assert sec.validate_password("correct horse battery staple", "admin") == []
    assert sec.validate_password("short1", "admin")
    assert sec.validate_password("aaaaaaaaaaaaaaaa", "admin")  # too few distinct characters
    assert sec.validate_password("Password123!!!admin", "admin")  # contains the username
    assert sec.validate_password("password123", "admin")
    assert sec.validate_password("x" * 200, "admin")


def test_username_policy():
    assert sec.validate_username("admin.user-1") == []
    for bad in ("", "ab", "has space", "a" * 33, "semi;colon", "<script>"):
        assert sec.validate_username(bad)


def test_tokens_are_long_unique_and_hashed_deterministically():
    ts = {sec.new_token() for _ in range(200)}
    assert len(ts) == 200 and all(len(t) >= 43 for t in ts)
    t = sec.new_token()
    assert sec.token_hash(t) == sec.token_hash(t) != t and len(sec.token_hash(t)) == 64


def test_constant_time_equal():
    assert sec.constant_time_equal("abc", "abc") and not sec.constant_time_equal("abc", "abd")
    assert not sec.constant_time_equal("abc", "abcd")


def test_rate_limiter_sliding_window():
    rl = sec.RateLimiter()
    assert all(rl.allow("k", 3, 60, now=t) for t in (0, 1, 2))
    assert not rl.allow("k", 3, 60, now=3)
    assert rl.allow("other", 3, 60, now=3)  # keys are independent
    assert rl.allow("k", 3, 60, now=61)  # window slid past the first hit


def test_security_headers_present():
    h = sec.security_headers()
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff" and h["Cache-Control"] == "no-store"
    assert h["Referrer-Policy"] == "no-referrer" and h["X-Frame-Options"] == "DENY"
