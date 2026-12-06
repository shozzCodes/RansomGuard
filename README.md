# RansomGuard

Ransomware detection **product** (self-hosted web app): submit pre-extracted memory/process features for one
sample or a batch, get a "malware-like profile" verdict with a plain-language explanation (it is not ransomware-specific), keep scan history, export reports.
Decision-support triage only; not antivirus or EDR. The model design is based on *Deep Learning-Based
Ransomware Detection Using Behavioral and System-Level Features* (M. Shozab, SMIU Karachi).

**Status: Phases 0-6 complete (setup, data audit, splits, baselines, model bundle, backend core, batch scanning/history/dashboard/settings/reports). The API layer needs its first real test run (`make test` after installing requirements-dev.txt); no UI yet.**

See `CLAUDE.md` for the plan and phases.

## Quick start

Works on Windows PowerShell, macOS and Linux (no `make` needed):

    python -m venv .venv
    .venv\Scripts\Activate.ps1        # Windows PowerShell   (macOS/Linux: source .venv/bin/activate)
    python tasks.py setup               # installs requirements-dev.txt
    python tasks.py test                # runs all tests
    python tasks.py format              # one-time code formatting
    python tasks.py api                 # dev server on http://localhost:8000 (plain-http cookies)

`make <task>` is equivalent where `make` is installed. ML tasks: `prepare`, `train`, `bundle`
(they need the dataset in `data/raw/malmem.csv`, see `data/README.md`).

## Safety

The app scores numeric feature vectors only. It never runs or stores malware.
