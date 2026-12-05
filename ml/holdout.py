"""Family hold-out gate (internal). Leave-one-ransomware-family-out, full protocol per fold.

For each (model, family, seed): hold the family out of train/val, tune hyperparameters and the
threshold on VALIDATION (without that family), then score that family + the benign test rows.
Resumable: one JSON per fold in artifacts/holdout/. Usage:
    python -m ml.holdout [--models ...] [--budget 240]   # stops starting folds after budget seconds
    python -m ml.holdout --summary
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np

from ml.config import load_config
from ml.data import load_task
from ml.evaluate import evaluate
from ml.models import default_threshold, score
from ml.prepare import build
from ml.train import fit_and_select

FAMILIES = ["Ako", "Conti", "Maze", "Pysa", "Shade"]
OUT = Path("artifacts/holdout")


def run_fold(task, cfg, name, family, seed) -> dict:
    p = build(task, cfg, seed, holdout_family=family)
    model, params, _, thr = fit_and_select(p, name, seed, cfg)
    s_test = score(model, p.X["test"])
    pos = p.meta["test"]["family"].to_numpy() == family
    r = evaluate(p.y["test"], s_test, thr)
    return {
        "model": name, "family": family, "seed": seed, "best_params": params,
        "threshold": thr, "default_threshold": default_threshold(name),
        "unseen_family_rows": int(pos.sum()),
        "recall_unseen_family": r["recall"], "fpr": r["fpr"],
        "confusion": r["confusion"],
    }


def summarize(cfg: dict, out: Path = OUT) -> dict:
    g = cfg["gate"]
    rows = [json.loads(f.read_text()) for f in sorted(out.glob("*.json"))]
    res: dict = {"criteria": g, "models": {}}
    for name in sorted({r["model"] for r in rows}):
        rs = [r for r in rows if r["model"] == name]
        rec = np.array([r["recall_unseen_family"] for r in rs])
        fpr = np.array([r["fpr"] for r in rs])
        expected = len(FAMILIES) * len(g["holdout_seeds"])
        res["models"][name] = {
            "folds": len(rs), "folds_expected": expected,
            "mean_recall": round(float(rec.mean()), 4), "worst_recall": round(float(rec.min()), 4),
            "mean_fpr": round(float(fpr.mean()), 5),
            "per_family_mean_recall": {
                f: round(
                    float(np.mean([r["recall_unseen_family"] for r in rs if r["family"] == f])), 4
                )
                for f in FAMILIES
            },
            "passed": bool(
                len(rs) == expected and rec.mean() >= g["min_mean_recall"]
                and rec.min() >= g["min_worst_recall"] and fpr.mean() <= g["max_mean_fpr"]
            ),
        }
    return res


def main() -> None:
    cfg = load_config()
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="*", default=cfg["baselines"]["models"])
    ap.add_argument("--budget", type=float, default=240)
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if not a.summary:
        task = load_task(cfg["dataset"]["path"], cfg["dataset"]["positive_class"], True)
        t0, left = time.time(), 0
        for name in a.models:
            for fam in FAMILIES:
                for seed in cfg["gate"]["holdout_seeds"]:
                    f = OUT / f"{name}_{fam}_seed{seed}.json"
                    if f.exists():
                        continue
                    if time.time() - t0 > a.budget:
                        left += 1
                        continue
                    f.write_text(json.dumps(run_fold(task, cfg, name, fam, seed), indent=2))
        print(f"folds still to run: {left}")
    res = summarize(cfg)
    Path("artifacts/holdout_summary.json").write_text(json.dumps(res, indent=2))
    for n, m in res["models"].items():
        print(f"{n:20s} folds {m['folds']}/{m['folds_expected']} mean_recall {m['mean_recall']} "
              f"worst {m['worst_recall']} mean_fpr {m['mean_fpr']} PASS={m['passed']}")


if __name__ == "__main__":
    main()
