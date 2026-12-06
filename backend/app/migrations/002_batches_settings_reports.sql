-- Phase 6: batch scanning, application settings, report log, extra indexes.
CREATE TABLE batches (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    filename TEXT NOT NULL,                           -- sanitised display name only
    status TEXT NOT NULL CHECK (status IN ('queued','running','cancelling','completed','failed','cancelled')),
    rows_total INTEGER NOT NULL,
    rows_done INTEGER NOT NULL DEFAULT 0,
    rows_failed INTEGER NOT NULL DEFAULT 0,
    started_at TEXT,
    finished_at TEXT,
    error TEXT,
    threshold_used REAL,
    model_version TEXT
);
CREATE INDEX idx_batches_created ON batches(created_at DESC);
CREATE TABLE batch_errors (
    id INTEGER PRIMARY KEY,
    batch_id TEXT NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    row_number INTEGER NOT NULL,
    code TEXT NOT NULL,
    message TEXT NOT NULL,
    fields TEXT
);
CREATE INDEX idx_batch_errors_batch ON batch_errors(batch_id, row_number);
CREATE TABLE app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,                              -- JSON
    updated_at TEXT NOT NULL
);
CREATE TABLE reports (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('scan_pdf','batch_pdf','batch_csv','history_csv')),
    target_id TEXT,
    filename TEXT NOT NULL
);
CREATE INDEX idx_reports_created ON reports(created_at DESC);
CREATE INDEX idx_scans_batch ON scans(batch_id);
CREATE INDEX idx_scans_verdict ON scans(verdict_key, created_at DESC);
