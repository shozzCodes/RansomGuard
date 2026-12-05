# RansomGuard

Ransomware detection **product** (self-hosted web app): submit pre-extracted memory/process features for one
sample or a batch, get a ransomware-likelihood verdict with an explanation, keep scan history, export reports.
Decision-support triage only; not antivirus or EDR. The model design is based on *Deep Learning-Based
Ransomware Detection Using Behavioral and System-Level Features* (M. Shozab, SMIU Karachi).

**Status: Phases 0-4 complete (setup, data audit, splits, baselines, model + product bundle). No product UI or API exists yet.**

See `CLAUDE.md` for the plan and phases.

## Quick start (so far)

    make setup
    make lint
    make test
    make prepare      # builds the grouped split + writes artifacts/split_report.json

## Safety

The app scores numeric feature vectors only. It never runs or stores malware.
