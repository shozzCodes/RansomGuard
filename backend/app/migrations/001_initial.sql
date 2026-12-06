-- Phase 5: single admin, sessions, login attempts, scans, audit log.
CREATE TABLE users (
    id INTEGER PRIMARY KEY CHECK (id = 1),            -- exactly one account is possible
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    password_changed_at TEXT NOT NULL
);
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,                  -- sha256 of the cookie value, never the value
    csrf_token TEXT NOT NULL,                         -- useless without the session cookie
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip TEXT
);
CREATE TABLE login_attempts (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    ip TEXT NOT NULL,
    username TEXT NOT NULL,
    success INTEGER NOT NULL
);
CREATE INDEX idx_attempts_ip ON login_attempts(ip, ts);
CREATE INDEX idx_attempts_user ON login_attempts(username, ts);
CREATE TABLE scans (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    batch_id TEXT,
    sample_id TEXT,
    model_version TEXT NOT NULL,
    threshold_used REAL NOT NULL,
    review_threshold REAL NOT NULL,
    score_logit REAL NOT NULL,
    probability REAL NOT NULL,
    verdict_key TEXT NOT NULL CHECK (verdict_key IN ('malware_like', 'review', 'low')),
    verdict_label TEXT NOT NULL,
    features_json TEXT,                               -- NULL when the privacy setting is off
    explanation_json TEXT NOT NULL,
    out_of_range_json TEXT NOT NULL
);
CREATE INDEX idx_scans_created ON scans(created_at DESC);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT,
    action TEXT NOT NULL,
    target TEXT,
    ip TEXT,
    detail TEXT
);
