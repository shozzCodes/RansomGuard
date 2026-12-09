# RansomGuard API (v1, Phases 5-6)

Base path `/api/v1`. JSON only. OpenAPI: `/api/v1/openapi.json` (Swagger UI off unless `RG_ENABLE_DOCS=1`).
Run: `make api` (development, plain http) or `uvicorn backend.app.main:create_app --factory`.

## Authentication model
Single administrator, created once via `/auth/setup`. Login sets an HttpOnly, SameSite=Strict session
cookie (`__Host-rg_session` when Secure is on). Every state-changing request (POST/DELETE) also needs the
header `X-CSRF-Token` (value returned by login and `/auth/me`) and, if the browser sends `Origin`, it must
match the frontend origin.

## Endpoints
| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/health` | none | liveness |
| GET | `/ready` | none | 200 only when DB is migrated **and** the model bundle verified; else 503 |
| GET | `/auth/status` | none | `{setup_required}` |
| POST | `/auth/setup` | none | one time only; 201; 409 `setup_already_done` afterwards |
| POST | `/auth/login` | none | sets cookie; returns `{user, csrf_token, expires_at}`; 401 generic; 429 when locked |
| GET | `/auth/me` | session | restores `csrf_token` after a page reload |
| POST | `/auth/logout` | session + CSRF | 204 |
| POST | `/auth/change-password` | session + CSRF | 204; signs out every session |
| GET | `/model` | session | version, thresholds, labels, input contract, known limitations |
| GET | `/features` | session | catalogue of the 55 inputs: `{groups[], features[{name,label,description,group,typical,min,max}]}`; `typical` is the benign median, `min`/`max` the training range |
| GET | `/template.csv` | session | header-only CSV: `sample_id` + the 55 feature columns |
| POST | `/scans` | session + CSRF | analyze one record; 201 |
| GET | `/scans/{id}` | session | stored result |
| DELETE | `/scans/{id}` | session + CSRF | 204 |

The Phase 6 endpoints are listed further down.

## POST /scans
```json
{ "sample_id": "host-01 (optional)", "features": { "pslist.nproc": 41, "...": 0 } }
```
`features` must contain exactly the 55 columns in `/model` -> `input_contract.columns` (any order), finite
numbers only. `Category` / `Class`, if present, are ignored with a notice and never used.

Response (201):
```json
{ "id": "…32 hex…", "created_at": "…", "sample_id": null,
  "verdict": {"key": "malware_like|review|low", "label": "Malware-like profile"},
  "score": {"logit": 7.1, "probability": 0.999},
  "thresholds": {"malware_like_logit": 1.846, "review_logit": -6.833},
  "model": {"version": "0.1.0"},
  "explanation": {"summary": "plain sentence",
                  "raises_score": [ {feature, label, description, group, value, benign_typical,
                                     direction: "higher|lower|same", contribution, z_score} ],
                  "lowers_score": [ … ]},
  "input": {"out_of_range": ["…"], "unusual": false, "notices": []},
  "features": { … } | null,
  "advisory": "Decision-support triage only. …" }
```
`features` is `null` when the privacy setting `RG_STORE_FEATURES=0` is on. `input.unusual` is true when at
least 3 features lie outside the range seen in training (results are less trustworthy then).

`raises_score` is empty when the verdict is `low` (nothing pushed the score past a threshold), so the UI
never presents a benign result with "reasons for suspicion". `direction` says whether the submitted value
is higher or lower than the typical benign value, which matters because a *lower*-than-normal value can
raise the score.

## Errors
Always `{"error": {"code", "message", "details", "request_id"}}`. Codes are the contract; messages are for people.

| Status | code | When |
|---|---|---|
| 400 | `invalid_request` | malformed body / unknown top-level fields |
| 400 | `invalid_columns` | missing or unexpected feature columns (`details` lists names, capped at 20) |
| 400 | `invalid_value` | non-numeric, NaN, infinite or absurdly large value (`details.fields`) |
| 400 | `invalid_sample_id`, `invalid_username`, `weak_password` | field rules (`details.problems`) |
| 401 | `unauthorized` | no/invalid/expired session, or wrong credentials (always the same message) |
| 403 | `csrf_failed`, `wrong_password` | CSRF/origin check; wrong current password |
| 404 | `not_found` | unknown scan or route |
| 409 | `setup_already_done`, `setup_required` | account setup state |
| 411 / 413 | `length_required`, `payload_too_large` | body size rules (default max 1 MB) |
| 429 | `rate_limited` | login lockout or per-IP limit; `Retry-After` header |
| 503 | `model_unavailable` | model bundle missing or failed its integrity check |
| 500 | `internal_error` | never contains details; use `request_id` to find the log line |

---

# Phase 6 endpoints

All need a session. Every POST/PUT/DELETE also needs `X-CSRF-Token`. List endpoints return
`{items, total, limit, offset, has_more}`.

## Batch scanning
| Method | Path | Notes |
|---|---|---|
| POST | `/batches` | multipart field `file` (a `.csv`, max 10 MB, max 50,000 rows). Returns **202** with the batch (`status: queued`). Whole-file problems are 400 (`invalid_columns`, `not_text`, `invalid_encoding`, `empty_file`, `invalid_csv`), 413 (`too_many_rows`, `payload_too_large`), 429 `queue_full` |
| GET | `/batches` | newest first (`limit` 1-100, `offset`) |
| GET | `/batches/{id}` | `status` queued / running / cancelling / completed / cancelled / failed, `progress` 0-1, `rows {total, scored, failed}`, `counts` per verdict |
| POST | `/batches/{id}/cancel` | queued: cancelled at once. Running: stops after the current chunk, rows already scored are kept. 409 `not_cancellable` if finished |
| DELETE | `/batches/{id}` | removes the batch and its scans. 409 `batch_busy` while active |
| GET | `/batches/{id}/results` | same filters as history (`verdict`, `q`, `sort`, ...) |
| GET | `/batches/{id}/errors` | skipped rows: `{line, code, message, fields}` (line 1 is the header) |

CSV rules: header must contain all 55 feature columns (any order); optional `sample_id`; `Category`/`Class`
are ignored with a notice; comma-separated UTF-8 only. A bad row (empty/non-numeric/NaN/infinite/huge value,
wrong field count, bad `sample_id`) is reported and skipped; **it never stops the batch**. After a server restart,
unfinished batches become `failed` ("Interrupted by a restart").

## History and exports
| Method | Path | Notes |
|---|---|---|
| GET | `/scans` | filters: `verdict` (comma list of malware_like, review, low), `batch_id`, `q` (sample id contains / scan id prefix; `%` and `_` are literal), `date_from`, `date_to` (inclusive, `YYYY-MM-DD`, UTC), `sort` (newest, oldest, score_desc, score_asc), `limit` 1-200, `offset` |
| POST | `/scans/delete` | `{"ids": [...]}` up to 500 -> `{deleted}` |
| GET | `/exports/scans.csv` | same filters; never contains feature values; up to 50,000 rows |
| POST | `/data/wipe` | body `{"confirm": "DELETE ALL DATA"}`: deletes all scans, batches and report records. The account and the audit trail stay |

## Dashboard
`GET /dashboard/summary?days=30` (1-365): `totals` (all-time, today, last 7 days, by verdict), `flagged_rate`,
`needs_review`, `unusual_inputs`, a zero-filled daily `trend`, `recent_scans`, `batches {active, recent}`, and
`model {ready, version, thresholds}`. Dates are UTC.

## Settings
`GET /settings` -> `{settings, threshold}`; `PUT /settings` with any of:
| Key | Values |
|---|---|
| `retention_days` | 0 (keep forever) to 3650; default 30. Old scans/batches/reports are purged at startup and hourly |
| `store_features` | true/false. false = keep scores and explanations only, not submitted values |
| `theme` | `system`, `light`, `dark` |
| `threshold_override_logit` | number within `threshold.allowed_range_logit`, or `null` to restore the validated default. Affects **new** scans only (each scan stores the threshold it used); audit-logged; the response repeats the trade-off warning |
Updates are all-or-nothing (400 `invalid_setting` otherwise).

## Reports
| Method | Path | Content |
|---|---|---|
| GET | `/reports/scans/{id}.pdf` | verdict, score, thresholds, top features, input notes, limitations, advisory |
| GET | `/reports/batches/{id}.pdf` | counts, ranked flagged samples (100 / 50 review rows max), skipped rows, limitations |
| GET | `/reports/batches/{id}.csv` | scored rows, highest score first |
| GET | `/reports` | log of generated reports (kind, target, file name, time) |
Text cells in every CSV that begin with `= + - @` (or tab/CR) get a leading `'` so spreadsheets cannot run them as
formulas; numbers stay numbers. Reports say "Malware-like profile", never "safe", "clean" or "ransomware detected".

New error codes: `invalid_query` (400), `invalid_setting` (400), `invalid_file` (400), `confirmation_required` (400),
`queue_full` (429), `not_cancellable` / `batch_busy` (409).
