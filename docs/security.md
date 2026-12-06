# Security notes (Phase 5)

## Threat model (self-hosted triage tool)
Assets: the admin account, stored scan history (may contain feature values), the model bundle's integrity.
Attackers considered: a remote unauthenticated user, a malicious web page the admin visits (CSRF), a
malicious uploaded/submitted record, a tampered model file. Not considered: a compromised host.

## Controls implemented and tested (core, 101 tests)
| Control | Where |
|---|---|
| scrypt password hashing (N=2^15, r=8, p=3), per-user salt, parameters stored in the hash, rehash on login when cost is raised | `security.py`, `auth.py` |
| Password policy: >= 12 chars, <= 128, not common, not containing username | `security.py` |
| Single admin enforced by the database (`CHECK id = 1`), one-time setup | `migrations/001`, `auth.py` |
| Generic login errors; a hash is verified even for unknown users (no account/timing oracle) | `auth.py` |
| Login throttling in the database: 5 failures per IP / 10 per username in 15 min, counted since last success; survives restarts | `auth.py` |
| 256-bit session tokens; only the SHA-256 is stored; idle (30 min) and absolute (12 h) expiry; password change revokes all sessions | `auth.py` |
| CSRF token compared in constant time | `auth.py` |
| Strict input validation: exact columns, finite numbers only, capped error lists, safe `sample_id` charset; values are never echoed in errors | `ingest.py` |
| Parameterised SQL only; migrations checksummed (edited migration refuses to run) | `db.py` |
| Model bundle SHA-256 manifest verified at startup; any failure disables scoring (fail closed, `/ready` = 503); bundle is JSON only (no pickle) | `model_service.py` |
| Logs contain ids/verdicts, never feature values, passwords or tokens (tested) | `logging_setup.py`, `scans.py` |
| Privacy switch: store scores only, not submitted features | `scans.py` |
| Audit log for setup, login, failures, logout, scans, password changes (no secrets) | `auth.py` |

## Controls in the HTTP layer (written, NOT yet executed: see below)
HttpOnly + SameSite=Strict + Secure (`__Host-` prefix) session cookie; Origin check and `X-CSRF-Token` on
POST/DELETE; security headers (CSP `default-src 'none'`, nosniff, frame deny, no-referrer, no-store); per-IP rate
limit; 1 MB body limit (Content-Length required); trusted hosts; CORS limited to the frontend origin; Swagger UI
off by default; request ids; no stack traces or values in 500 responses.

## Added in Phase 6 (core tested; HTTP routes not yet executed)
| Control | Where |
|---|---|
| Uploads: `.csv` only, size cap read in bounded form, NUL bytes / non-UTF-8 rejected, strict column match, per-row numeric validation, row cap 50,000, parsed as text and never executed | `csvio.py`, `routes_data.py` |
| Upload filenames sanitised (path stripped, odd characters replaced, leading `= + - @` removed) and never logged | `batches.py` |
| Bounded queue (3 waiting uploads) + one worker; per-row error isolation; cancel; restart marks unfinished batches failed | `batches.py` |
| CSV export formula-injection protection on every text cell; BOM for correct UTF-8 in spreadsheets | `reports.py` |
| Report wording constraints enforced by tests (no "safe", "clean", "ransomware detected") | `test_reports.py` |
| History search: SQL sort/filter chosen from allowlists, `%`/`_` escaped, bulk delete capped at 500 ids | `scans.py` |
| Guarded threshold override: bounded range, audit-logged, new scans only, restart-safe | `app_settings.py` |
| Retention: scans/batches/reports by age, expired sessions, login attempts (30 d), audit log (365 d); startup + hourly | `retention.py` |
| Destructive wipe needs an exact confirmation phrase and keeps the audit trail | `routes_data.py`, `scans.py` |

## Honest status
- FastAPI/Starlette could not be installed in the build sandbox, so `backend/app/main.py`, `api/*` and
  `tests/test_api.py` have **never been executed**. Only static checks were done (compiles, no undefined names,
  imports resolve). Install `requirements-dev.txt` and run `make test`; fix anything that fails before relying on it.
- Deviations from the original plan, made because the packages were unavailable and to keep dependencies few:
  scrypt (stdlib) instead of Argon2; `sqlite3` + checksummed SQL migrations instead of SQLAlchemy/Alembic; own
  sliding-window rate limiter instead of slowapi. Hashes are self-describing, so moving to Argon2 later is a
  rehash-on-login change. SQL is confined to `auth.py`, `scans.py`, `db.py`.
- Behind a reverse proxy, the client IP seen by the app is the proxy's. Trusting `X-Forwarded-For` is deliberately
  not implemented yet; do not expose the app directly without TLS.
- A determined attacker who can reach the login page can lock the single admin out for up to 15 minutes by
  failing 10 times per username from many IPs. The alternative (no per-user lock) allows distributed guessing.
- Batch rows keep the threshold in force when each row was scored; changing the override while a batch runs can
  mix thresholds within it (rare; each scan records the one it used).
- One worker thread means one batch at a time; large uploads queue (3 max). Fine for a single-admin tool.
- Not yet done (later phases): dependency audit in CI (`pip-audit`, `npm audit`), container hardening, backup guidance.
