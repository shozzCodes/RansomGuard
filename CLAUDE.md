# CLAUDE.md — RansomGuard: Ransomware Detection Product

> Working rules and build plan for Claude Code.
> Origin: the model design comes from *"Deep Learning-Based Ransomware Detection Using Behavioral and
> System-Level Features"* (M. Shozab, SMIU Karachi). **RansomGuard is a product, not a research
> platform.** The paper informs the ML method and the honesty rules; it is not shown in the UI.

---

## 0. Direction change (read first)

| Before | Now |
|---|---|
| Detect page + Research Explorer | **Product only:** Dashboard, Analyze, Batch Scan, Scan Results, History, Reports, Settings |
| Charts of model comparison, ablations, ROC curves in the UI | **Removed.** Metrics stay internal for ML development |
| Stateless, session-only history | **Persistent scan history** (SQLite) with retention and privacy controls |
| Audience: portfolio reviewers reading the paper | Audience: security analysts, IR responders and small teams who need a triage tool |

Unchanged: dataset, leakage-aware evaluation, safety rules, honesty rules, ML pipeline (Phases 0–3 stand).

---

## 1. Product definition

**What it is:** a self-hosted web app that takes **pre-extracted numeric memory/process features**
(the 55 VolMemLyzer-style features of CIC-MalMem-2022) for one sample or a batch, and returns a
ransomware-likelihood verdict with a plain-language explanation, stored history, and exportable reports.

**What it is not**
- Not antivirus/EDR, and not a replacement for either. It is a **decision-support triage tool**.
- Not a file scanner. It never opens, runs, unpacks or inspects executables, documents or memory dumps.
  "File analysis" means **uploading a feature file (CSV/JSON)**. Raw `.raw` memory dumps are out of
  scope for v1 (feature extraction needs Volatility/VolMemLyzer in an isolated lab; see Future work).
- Not real-time monitoring. It scores records you submit.
- Trained on Benign vs Ransomware, but it also flags 97-99% of spyware/Trojan rows and a 3-class model
  could not separate ransomware from other malware. It is a **malware-like-profile** detector, not a
  ransomware-specific one, and all wording must reflect that.

**Core promise:** honest, fast, explainable triage: *"These features look like ransomware in the
training data (probability 0.97, above the 0.xx threshold)"*, never *"this machine is safe/infected"*.

**Verdict vocabulary (UI and reports):** `Malware-like profile` / `Needs review` /
`No malware indicators found`. Never say "ransomware detected", "safe", "clean" or "protected". Every result shows model version, threshold used, timestamp.

---

## 2. Non-negotiables

### 2.1 Safety
- Never write, fetch, build or run ransomware/malware. Never add a code path that executes or parses
  uploaded content as anything other than numeric text (CSV/JSON).
- No upload of binaries or memory dumps in v1. Reject by content, not just extension.
- Sample/demo data is real held-out dataset rows only, and only if the dataset licence allows it.
  Never fabricate "ransomware" records.

### 2.2 Honesty (product claims)
- **Never invent metrics.** Any number shown to a user comes from our artifacts.
- Do **not** claim real-time detection, protection, or detection of unseen ransomware beyond what the
  internal family hold-out test shows.
- Phase 3 baselines score about 99.9% on this dataset, even a linear model does. That is **not** evidence of
  real-world accuracy:
  this is a VM-collected, single-source dataset and may contain collection artefacts. Keep that caveat in
  the model information screen and README. No marketing numbers.
- Model information screen shows version, threshold, training dataset, date and known limitations.
  Headline test numbers are shown only with those limitations next to them (decision at Phase 6).

### 2.3 ML integrity (unchanged)
- Label comes from `Category`, not `Class`. Malware split by **executable id**; benign split row-level
  (user decision). Shared executable ids stay together. All preprocessing fitted on train only.
- Threshold and hyperparameters chosen on validation only. Test evaluated once. Multi-seed reporting.
- Family hold-out evaluation stays as an internal gate before any model is shipped.

---

## 3. Decisions

**Locked**
| Topic | Choice |
|---|---|
| Stack | Python 3.11 + FastAPI, React + Vite + TypeScript, Docker Compose |
| Persistence | SQLite via stdlib `sqlite3` + checksummed SQL migrations (changed from SQLAlchemy/Alembic: not installable in the build sandbox; SQL is confined to 3 modules, so a later switch is contained) |
| Passwords / auth | scrypt (stdlib, N=2^15 r=8 p=3, self-describing hashes) instead of Argon2; single admin, HttpOnly SameSite=Strict session cookie, CSRF token + Origin check; limiter and lockout implemented in-house |
| Batch scans | In-process background worker with progress tracking (no Celery/Redis in v1) |
| Reports | Server-side PDF (ReportLab) and CSV; HTML print view is not enough |
| Benign grouping | Row-level stratified; no session assumption |
| Shared executable ids | Kept together in one subset, never dropped |
| Metrics in UI | Internal only; no Research Explorer |

**Open (ask the user before the phase that needs them)**
1. ~~Authentication~~ **RESOLVED (user): single admin account with login** (implemented in Phase 5).
2. ~~Shipped model~~ **RESOLVED by the pre-declared rule:** all five models pass the hold-out gate and tie on
   validation; Logistic Regression wins the interpretability tie-break (override possible, see Phase 4 notes).
3. **Deployment target (Phase 9).** Default: `docker compose up` self-hosted.
4. ~~Verdict scope~~ **RESOLVED (Option A).** The 3-class feasibility test failed all pre-declared criteria
   (`docs/baseline_findings.md`), so verdicts are `Malware-like profile` / `Needs review` /
   `No malware indicators found` and the product never claims ransomware-specific detection.
   Revisit only with a different dataset or features.

---

## 4. Repository layout (target)

```
ransomguard/
├── CLAUDE.md  README.md  Makefile  docker-compose.yml  .env.example
├── .github/workflows/ci.yml
├── data/                       # raw dataset never committed; README explains download
├── ml/                         # INTERNAL: training and evaluation. No web imports.
│   ├── config.yaml  config.py
│   ├── audit.py  data.py  split.py  preprocess.py      (done)
│   ├── prepare.py  models.py  evaluate.py  train.py    (done / Phase 3)
│   ├── aggregate.py  sanity.py spike_threeclass.py     (done)
│   ├── ann.py  holdout.py  select_model.py             (done, Phase 4)
│   ├── explain.py  bundle.py  export.py                (done, Phase 4: bundle writer + reference scorer)
│   └── tests/
├── artifacts/
│   ├── runs/  metrics.json  split_report.json   # INTERNAL dev artifacts. Backend must never read these
│   └── model/                  # PRODUCT BUNDLE, the only thing the backend loads
│       ├── model.json  reference_stats.json  model_card.json  manifest.json   # JSON only, no pickle
├── backend/
│   ├── app/
│   │   ├── main.py             # app factory, middleware, lifespan (load bundle, run migrations)
│   │   │   ├── config.py errors.py logging_setup.py security.py db.py migrations/*.sql   (done)
│   │   ├── auth.py ingest.py model_service.py scans.py context.py                 (done)
│   │   ├── api/                # deps, middleware, routes, schemas (thin HTTP layer, Phase 5)
│   │   ├── main.py             # create_app factory
│   │   ├── csvio.py batches.py app_settings.py dashboard.py retention.py reports.py        (done, Phase 6)
│   │   └── data/feature_dictionary.json   # plain-language description of each of the 55 features
│   └── tests/
├── frontend/
│   ├── e2e/                    # optional Playwright suite + stub server on the real backend core
│   └── src/
│       ├── api/                # hand-written typed client and response types (docs/api.md)
│       ├── lib/                # pure logic, unit-tested: parseInput, format, scale, routes, errors
│       ├── state/              # router, useAsync, auth, theme, toasts
│       ├── components/         # Shell, ScoreRuler, Ledger, VerdictBadge, dialog, state views
│       └── pages/              # Login/Setup, Dashboard, Analyze, ScanDetail (+ Phase 8: Batch, History, Reports, Settings)
└── docs/                       # data_audit.md, baseline_findings.md (internal), architecture.md, security.md
```

Rules: `ml/` runs standalone. The backend loads **only** `artifacts/model/`. The frontend talks only to
`/api/v1`. Internal dev artifacts never ship in the Docker image.

---

## 5. ML pipeline (internal; Phases 0–4)

Unchanged from the existing implementation. Key facts:

- Task: Benign vs Ransomware. 29,227 benign / 9,523 ransomware (997 executables) after removing 6 exact
  duplicates. 55 raw features; 4 constant in this task, so 51 are used.
- Split 70/15/15, grouped by executable (malware) and by row (benign). Family hold-out: held-out family is
  removed from train/val; test = that family + primary test benign rows.
- Baselines (Phase 3): Logistic Regression, Decision Tree, Random Forest, SVM, balanced class weights,
  hyperparameters by validation average precision, threshold = highest validation recall with validation
  FPR <= 1% (target is a config **assumption**, editable).
- ANN (Phase 4, **implemented in NumPy** because TensorFlow cannot be installed in the build environment;
  gradient-checked; same settings): Dense128-ReLU, Dropout 0.3, Dense64-ReLU, Dropout 0.3, Dense32-ReLU, Dense1-sigmoid;
  class-weighted BCE, Adam lr 0.001, batch 256, 100 epochs max, early stopping patience 10.

**Product additions (Phase 4)**
- **Verdict bands** (on the logit scale, validation only): `Malware-like profile` >= 1.846 (FPR <= 1%);
  `Needs review` from -6.833 (most sensitive threshold with validation FPR <= 2%, an alert-volume
  assumption in config); otherwise `No malware indicators found`.
- **Explanations:** global importance (permutation, validation) plus per-record deviation from a benign
  reference (median/MAD on train) so each result lists its top contributing features in plain language. No
  causal claims; wording is "features that look unusual compared with benign samples".
- **Input contract:** exactly the 55 raw feature columns (any order), optional `sample_id`. Constant
  columns are handled internally. `Category`/`Class` columns, if present, are ignored with a visible notice;
  they are never used for prediction.
- **Input-range check:** `reference_stats.json` stores per-feature training percentiles; inputs far outside
  them get an "unusual for this model" warning on the result.
- **3-class spike:** test Benign / Ransomware / Other malware with grouped splits; result decides open
  decision 4.
- **Bundle export** with semantic version, dataset sha256, seed(s), library versions, threshold, bands.
- **Gate:** no bundle is exported unless the selected model passed the family hold-out gate (enforced in
  `ml/export.py`). Bundle = JSON only (no pickle), sha256 manifest verified on startup.

---

## 6. Backend (FastAPI)

### 6.1 Data model (SQLite)
`scans` (id, created_at, batch_id?, sample_id?, model_version, threshold_used, score, verdict, features
JSON [nullable per privacy setting], explanation JSON), `batches` (id, created_at, filename, rows_total,
rows_done, status, counts per verdict, error), `settings` (key, value), `audit_log` (ts, actor, action,
target), `users` (if auth chosen).

### 6.2 API (`/api/v1`, OpenAPI is the contract)
| Method | Path | Purpose |
|---|---|---|
| GET | `/health`, `/ready` | liveness; readiness only when the model bundle and DB are loaded |
| GET | `/model` | version, threshold, limitations, feature schema (no research metrics) |
| POST | `/scans` | analyze one record (JSON) |
| POST | `/batches` | upload CSV/JSON, validate, return `202` + batch id |
| GET | `/batches/{id}` | status and progress |
| GET | `/batches/{id}/results` | paged, filterable results |
| GET | `/scans`, `/scans/{id}` | history with filters, search, pagination; scan detail |
| DELETE | `/scans/{id}`, `/scans` | delete one / bulk |
| GET | `/dashboard/summary` | KPIs, trend, recent activity, model/health status |
| GET | `/reports/scans/{id}.pdf`, `/reports/batches/{id}.pdf|.csv` | exports |
| GET/PUT | `/settings` | threshold override (guarded), retention, privacy, theme |
| GET | `/template.csv`, `/sample` | exact column template; held-out sample rows if licence allows |
| POST | `/auth/*` | only if authentication is chosen |

### 6.3 Security
- Strict schema validation; list exactly which columns are missing or unexpected. Reject NaN/inf, non-numeric,
  absurd magnitudes. Limits: 10 MB, 50,000 rows, CSV/JSON only, content sniffed, parsed as text, never executed.
- Threshold override is allowed but shows the validated default, the recall/FPR trade-off warning, and is
  audit-logged.
- Rate limiting, CORS locked to the frontend origin, security headers (CSP, X-Content-Type-Options, frame-ancestors none,
  Referrer-Policy), request-size limits, request IDs.
- **CSV/Excel formula injection protection** on every export (neutralise leading `= + - @`).
- Parameterised queries via ORM only. Secrets from env, never in the repo. Non-root Docker user. Dependency
  audit (`pip-audit`, `npm audit`) in CI.
- Privacy: setting to store scores only (not feature vectors); retention (default 30 days) enforced by a scheduled
  job; "delete all data" action. Logs never contain feature values or filenames of uploads.

### 6.4 Reliability
- Batch jobs: bounded queue, per-row error isolation (one bad row never kills the batch), progress, cancel, resume
  after restart (unfinished batches marked `failed` with a clear message, not left hanging).
- Model bundle checksum verified on startup; `/ready` fails closed if verification fails.
- Alembic migrations run at startup; backups documented (SQLite file copy).
- Deterministic scoring: same input and same model version give the same output.
- Timeouts, structured error responses (stable error codes), graceful shutdown.

---

## 7. Frontend (React + Vite + TypeScript)

**Libraries (changed in Phase 7):** runtime = React + React DOM only. Plain CSS with design tokens instead of
Tailwind; a tiny router and `useAsync` hook instead of React Router / TanStack Query; an SVG chart instead of
Recharts; Vitest (node environment, rendering via `react-dom/server`) instead of Testing Library; optional Playwright
tests in `frontend/e2e`. Reason: fewer packages to audit, and everything could be executed and tested. See
`docs/frontend.md`.

### 7.1 Pages
1. **Dashboard:** KPIs (scans today/total, flagged rate, needs-review count), detection trend, recent scans,
   active batch jobs, model status (version, ready/degraded). No research charts.
2. **Analyze:** one record via pasted row/JSON, small file, or a guided form grouped by feature family
   (processes, DLLs, handles, loader modules, injection, services, callbacks). Inline validation.
3. **Batch Scan:** drag-and-drop, client-side preview (rows, missing/extra columns), start, live progress, cancel,
   summary on completion.
4. **Scan Detail:** verdict badge, score vs threshold gauge, "why this verdict" (top features in plain language,
   from `feature_dictionary.json`), full feature table, model version/threshold, suggested next steps (isolate,
   preserve evidence, escalate; wording is advisory), export PDF/CSV, delete.
5. **History:** server-side pagination, filters (verdict, date, batch, text), sort, bulk select/delete/export.
6. **Reports:** generate and download per-scan or per-batch reports; list of generated reports.
7. **Settings:** threshold (guarded), retention and privacy, theme, **Model & Limitations** panel, data deletion,
   (account/password if auth).
8. **Login** (if auth chosen).

### 7.2 UX and quality bar
- Task-first navigation, keyboard accessible, WCAG AA, light/dark, responsive down to tablet; colour is never the
  only signal (icons + text for verdicts).
- Every view has loading, empty, error and "model not ready" states with a next action.
- Plain-language tooltips for every term; no unexplained jargon.
- Destructive actions need confirmation. Long operations show progress. Optimistic UI only where safe.
- Never show a number without its context (model version, threshold, timestamp).
- Performance: virtualised tables for large batches, lazy-loaded routes.

---

## 8. Reports
- **Scan report (PDF):** verdict, score, threshold, model version, top features, input summary, limitations
  paragraph, timestamp, report id.
- **Batch report (PDF/CSV):** counts by verdict, ranked list of flagged rows, parameters used, limitations.
- Every report ends with the advisory disclaimer. CSV exports are formula-injection safe.

---

## 9. Phases (stop at each checkpoint and summarise)

| # | Phase | Status |
|---|---|---|
| 0 | Setup: repo, tooling, CI skeleton | done |
| 1 | Data audit | done |
| 2 | Leakage-aware splits + preprocessing | done |
| 3 | Baselines (multi-seed), internal metrics, sanity checks | done (see `docs/baseline_findings.md`) |
| 4 | ANN, family hold-out gate, 3-class spike, model selection, explanations, input-range stats, **product model bundle** | done (`artifacts/model/`, `docs/model_bundle.md`) |

| 5 | Backend core: DB, migrations, inference, `/scans`, validation, security middleware, auth | core done and tested (101 tests); HTTP layer written, **not executed yet** (see `docs/security.md`) |
| 6 | Backend jobs and reporting: batches, history, dashboard summary, settings, PDF/CSV reports, retention | core done and tested (158 tests); HTTP routes written, **not executed yet** |
| 7 | Frontend shell + Dashboard + Analyze + Scan Detail | done and verified in a real browser (87 unit tests, 28 browser steps); real `npm install`/Vite/ESLint not yet run |
| 8 | Frontend Batch Scan + History + Reports + Settings | |
| 9 | Hardening and ship: security review, e2e tests, Docker, docs, README, release | |

Future work (not v1): memory-dump feature extraction in an isolated worker container; second model for
file-system behaviour features (needs a different dataset); multi-user roles; Postgres; SHAP.

---

## 10. Testing
- **ML:** leakage tests, metric formulas against hand-computed values, threshold selected on validation only,
  mutation checks that deliberately break leakage rules.
- **Backend:** pytest + httpx. Validation (bad/missing/extra columns, NaN, oversized, wrong type, empty), batch
  lifecycle (partial failure, cancel, restart), retention, formula-injection export, readiness failure when the
  bundle checksum is wrong, auth if chosen.
- **Frontend:** Vitest for validation and table logic; Playwright for upload -> result -> report flow.
- **CI:** ruff, black, mypy, pytest, eslint, tsc, vitest, build, Docker build, `pip-audit`, `npm audit`.

## 11. Conventions
Type hints everywhere; small pure functions; strict TypeScript, no `any`; generated API client; conventional
commits; no secrets in repo; ask before adding a dependency not in this plan; lines <= 100 chars.

## 12. README must include
Product pitch and screenshots, quick start (`docker compose up`), what it does and does **not** do, input format
and template, model and limitations (with the dataset caveat), security notes, safety statement, citation of the
source paper and CIC-MalMem-2022.

## 13. Definition of done (v1.0)
- [ ] Verified model bundle from leakage-aware training; family hold-out recorded
- [ ] Analyze, Batch, Scan Detail, History, Reports, Settings, Dashboard all work end to end
- [ ] Security checklist (section 6.3) implemented and tested; CI green incl. dependency audits
- [ ] Reports are formula-injection safe and carry limitations text
- [ ] No fabricated data/metrics; no "safe/clean" wording; limitations visible in-app and in README
- [ ] `docker compose up` works from a clean clone

---

## 14. Verified facts and decisions (carried over)

Source file `malmem.csv`: 58,058 rows (paper says 58,596), 55 numeric features. After filtering Benign vs
Ransomware and removing 6 exact duplicates: **29,227 benign / 9,523 ransomware (997 executables)**.
- `Class` is only Benign/Malware. **The label comes from `Category`**
  (`Benign` or `<Type>-<Family>-<executable id>-<run>.raw`).
- User decision 1: benign rows split row-level. Limitation: benign near-duplicates may sit in different subsets.
- User decision 2: shared executable ids are never dropped and stay together. For this task none span two
  ransomware families.
- Split is 70.0/15.0/15.0% of rows; family hold-out feasible for Ako, Conti, Maze, Pysa, Shade.
- Constant columns in task data: `pslist.nprocs64bit`, `handles.nport`,
  `svcscan.interactive_process_services`, `callbacks.ngeneric` -> 51 features used.

## 15. Instructions to Claude
- Read this file at the start of each session. Work phase by phase; stop at checkpoints.
- Never invent results. If a number is not in `artifacts/`, it is not in the product.
- Never write or run malware; never add a path that executes uploaded content.
- Do not let backend code import `ml/` training code or read `artifacts/runs` or `artifacts/metrics.json`.
- If real data contradicts this file, update the file and tell the user.
- Keep replies short; show diffs and test output.

### Phase 3 findings (internal; details in `docs/baseline_findings.md`)
- 4 baselines x 5 seeds: recall 0.9986-0.9997, FPR 0.0001-0.0005 on the grouped test split.
- No gross leakage found (shuffled-label control, unit tests, deliberate-bug checks).
- 7 single features reach AUC >= 0.99. Consistent with collection-environment differences; unconfirmed.
- Held-out families are detected (recall 0.993-1.000) but the same models flag 97-99% of spyware/Trojan
  rows as ransomware, so the model is not ransomware-specific.
- Phase log: 0 setup, 1 audit, 2 splits/preprocess, 3 baselines: done. Next: Phase 4.

### Phase 4 findings (internal; details in `docs/baseline_findings.md`, contract in `docs/model_bundle.md`)
- ANN (NumPy): recall 0.9992, FPR 0.0000 over 5 seeds. All 5 models pass the family hold-out gate
  (mean recall 0.996-0.998, worst fold >= 0.982) and tie on validation AP.
- Selection rule picks Logistic Regression (interpretability tie-break). The ANN is not worse; override is
  possible by changing `selection.simplicity_order` and adding ANN export support.
- 3-class feasibility failed (pairwise AUC 0.64 LR / 0.83 RF vs 0.95 needed) -> Option A wording.
- Bundle v0.1.0 exported: thresholds on logit scale 1.846 / -6.833, review band holds 90 test rows (all
  benign). Bundle test reproduces the recorded test result exactly.
- Phase log: 0-4 done. Next: Phase 5 (backend core). Open before Phase 5: authentication choice.

### Phase 5 findings (backend core; details in `docs/api.md`, `docs/security.md`)
- Core (config, security, DB+migrations, auth/sessions, ingest, model service, scans) verified by 101 tests,
  including exact numeric parity with the reference scorer, lockout and expiry behaviour, tamper detection,
  and "no values in logs".
- A real bug was found and fixed by the tests: an expired session's row was rolled back together with the error.
- The FastAPI layer (`main.py`, `api/*`, `tests/test_api.py`) has never run: FastAPI is not installable in the
  build sandbox. First thing to do on a machine with network: `pip install -r requirements-dev.txt && make test`.
- First-run flow: `GET /auth/status` -> `POST /auth/setup` -> `POST /auth/login` -> use the returned `csrf_token`
  on every POST/DELETE.
- Phase log: 0-5 done (5 pending first real run of the HTTP tests). Next: Phase 6 (batches, history, dashboard
  summary, settings, reports, retention).

### Phase 6 findings (backend jobs and reporting; API in `docs/api.md`)
- Built and tested in the core (158 tests): strict CSV batch parsing, bounded queue + worker with progress/cancel,
  per-row error isolation, restart recovery, history search/filter/bulk delete/wipe, dashboard summary, guarded
  threshold override, retention job, PDF (ReportLab) and spreadsheet-safe CSV reports.
- Bugs found by the tests while building: a nested database connection deadlocking `create()` (read settings before
  opening the write transaction); filename sanitiser let a leading `-` through.
- Design points: batch rows go into `scans` with `batch_id` (one history for everything); explanations for a "low"
  verdict list only what made it look benign; reports and exports never contain the full feature vector.
- HTTP routes (`api/routes_data.py`) and `tests/test_api_phase6.py` have never run (FastAPI not installable in the
  build sandbox). First step on a machine with network: `python tasks.py test`, then
  `python scripts/try_api.py --batch --csv data\raw\malmem.csv --n 10`.
- Phase log: 0-6 done (5 and 6 pending first real run of the HTTP tests). Next: Phase 7 (frontend shell, Dashboard,
  Analyze, Scan Detail).

### Phase 7 findings (frontend; see `docs/frontend.md`, `frontend/README.md`)
- Built: sign-in + first-run setup, shell, Dashboard, Analyze (paste/upload/guided form with live explanation of
  problems), Scan detail with the score ruler. Backend gained `GET /features` (labels, groups, typical values, ranges).
- Verified here: strict type check, 87 tests (incl. WCAG contrast of every colour pair in both themes and an XSS check),
  28 real-Chromium steps against the real backend core, screenshot review in light, dark and mobile.
- Found and fixed by that: stray hamburger button on desktop (CSS specificity), clipped needle and score label, wrapped
  table cells, control borders at 2.2:1 contrast, wrong progress expectation, and a stale "unusual input" worry
  (real unseen rows trip it only 0.2% of the time for ransomware and 0% for benign).
- Not yet run: real `npm install`, Vite build, ESLint, Vitest, and the FastAPI routes. Run `python tasks.py web-check`.
- Phase log: 0-7 done. Next: Phase 8 (Batch Scan, History, Reports, Settings screens).
