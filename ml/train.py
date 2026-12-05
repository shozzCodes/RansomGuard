"""Train baselines over several seeds (Phase 3).

Per run: grouped split (seed) -> preprocess (train only) -> grid search on VALIDATION ->
threshold chosen on VALIDATION -> test set scored ONCE. One JSON per (model, seed) in
artifacts/runs/. Re-running skips finished runs unless --force.

Usage: python -m ml.train [--models a b] [--seeds 0 1 2] [--force] [--save-models]
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import average_precision_score

from ml.config import load_config
from ml.data import TaskData, load_task
from ml.evaluate import curve_points, evaluate, select_threshold
from ml.models import DISPLAY, default_threshold, expand_grid, make_estimator, score
from ml.prepare import Prepared, build


def fit_and_select(p: Prepared, name: str, seed: int, cfg: dict):
    """Uses TRAIN and VALIDATION only. Returns (model, params, val_report, threshold)."""
    grid = expand_grid(cfg["baselines"]["grids"][name])
    fixed = cfg["baselines"].get("fixed", {}).get(name, {})
    best = None
    tried = []
    for params in grid:
        est = make_estimator(name, {**fixed, **params}, seed)
        if name == "ann":  # early stopping uses the VALIDATION set only
            m = est.fit(p.X["train"], p.y["train"], p.X["val"], p.y["val"])
        else:
            m = est.fit(p.X["train"], p.y["train"])
        ap = float(average_precision_score(p.y["val"], score(m, p.X["val"])))
        tried.append({"params": params, "val_average_precision": round(ap, 6)})
        if best is None or ap > best[0]:
            best = (ap, m, params)
    _, model, params = best
    s_val = score(model, p.X["val"])
    thr = select_threshold(p.y["val"], s_val, cfg["threshold"]["target_fpr"])
    return model, params, tried, thr


def run_baseline(task: TaskData, cfg: dict, name: str, seed: int) -> tuple[dict, object]:
    t0 = time.time()
    p = build(task, cfg, seed)
    model, params, tried, thr = fit_and_select(p, name, seed, cfg)
    s_val, s_test = score(model, p.X["val"]), score(model, p.X["test"])
    d_thr = default_threshold(name)
    result = {
        "model": name,
        "display_name": DISPLAY[name],
        "seed": seed,
        "best_params": params,
        "grid_tried": tried,
        "threshold_rule": (
            f"{cfg['threshold']['rule']} (target_fpr={cfg['threshold']['target_fpr']})"
        ),
        "threshold_chosen_on": "validation",
        "n_features": p.report["preprocessing"]["features_out"],
        "subsets": p.report["subsets"],
        "val_tuned": evaluate(p.y["val"], s_val, thr),
        # Test set: evaluated once, after hyperparameters and threshold were frozen.
        "test_tuned": evaluate(p.y["test"], s_test, thr),
        "test_default": evaluate(p.y["test"], s_test, d_thr),
        "test_curves": curve_points(p.y["test"], s_test),
        "seconds": round(time.time() - t0, 1),
    }
    return result, (model, p.pre)


def main() -> None:
    cfg = load_config()
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="*", default=cfg["baselines"]["models"])
    ap.add_argument("--seeds", nargs="*", type=int, default=cfg["seeds"])
    ap.add_argument("--out-dir", default="artifacts/runs")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--save-models", action="store_true", help="save the seed-0 models")
    a = ap.parse_args()
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    task = load_task(cfg["dataset"]["path"], cfg["dataset"]["positive_class"],
                     cfg["task"]["dedupe_exact_feature_rows"])
    for name in a.models:
        for seed in a.seeds:
            f = out / f"{name}_seed{seed}.json"
            if f.exists() and not a.force:
                print(f"skip {f.name} (exists)")
                continue
            res, (model, pre) = run_baseline(task, cfg, name, seed)
            f.write_text(json.dumps(res, indent=2))
            t = res["test_tuned"]
            print(f"{name:20s} seed={seed} recall={t['recall']:.4f} fpr={t['fpr']:.4f} "
                  f"f1={t['f1']:.4f} ({res['seconds']}s)")
            if a.save_models and seed == a.seeds[0]:
                Path("artifacts/baselines").mkdir(parents=True, exist_ok=True)
                joblib.dump({"model": model, "preprocess": pre},
                            f"artifacts/baselines/{name}.joblib")


if __name__ == "__main__":
    main()
