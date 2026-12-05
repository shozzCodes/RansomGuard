"""Export the product bundle for the selected model (Phase 4). Usage: python -m ml.export

Only linear (logistic) models can be exported so far; that is what the selection rule chose.
Test metrics are computed once here for the INTERNAL model card, after the threshold is frozen.
"""

from __future__ import annotations

import datetime as dt
import json
import platform
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn

from ml.bundle import LinearScorer, write_bundle
from ml.config import load_config
from ml.data import load_task
from ml.evaluate import evaluate, lowest_threshold_at_fpr, select_threshold
from ml.explain import reference_stats
from ml.prepare import build
from ml.train import fit_and_select

LIMITATIONS = [
    "Trained on one public dataset (CIC-MalMem-2022) of memory-derived features captured in lab "
    "virtual machines. Real-world accuracy is unknown and probably lower than lab results.",
    "Near-perfect scores in testing show the classes are easy to separate in this dataset (even a "
    "linear model does it); they are not evidence of real-world accuracy.",
    "The model detects a malware-like memory profile, not ransomware specifically: it also flags "
    "97-99% of spyware and Trojan samples, and ransomware could not be separated from other "
    "malware with these features.",
    "It analyses 55 pre-extracted memory/process features only. It does not open or scan files and "
    "cannot judge input that was extracted differently from the training data.",
    "Benign rows had no executable id, so near-duplicate benign records may sit in different "
    "training and test subsets.",
    "A decision-support triage tool: not antivirus or EDR, and no real-time protection.",
    "Malware that leaves these memory features unchanged, or evades them, may be missed.",
]


def logistic_to_json(pre, model, raw_cols: list[str]) -> dict:
    used = [raw_cols.index(n) for n in pre.feature_names_]
    return {
        "schema_version": 1, "type": "logistic_regression",
        "feature_columns": raw_cols, "used_idx": used,
        "scaler_mean": pre.scaler_.mean_.tolist(), "scaler_scale": pre.scaler_.scale_.tolist(),
        "coef": model.coef_[0].tolist(), "intercept": float(model.intercept_[0]),
    }


def main(out: str = "artifacts/model") -> None:
    cfg = load_config()
    sel = json.loads(Path("artifacts/selection.json").read_text())
    hold = json.loads(Path("artifacts/holdout_summary.json").read_text())["models"]
    name = sel["chosen"]
    if name != "logistic_regression":
        raise NotImplementedError(f"export for {name!r} is not implemented")
    if not hold[name]["passed"]:
        raise RuntimeError("selected model did not pass the family hold-out gate")

    seed = cfg["bundle"]["seed"]
    task = load_task(cfg["dataset"]["path"], cfg["dataset"]["positive_class"], True)
    p = build(task, cfg, seed)
    model, params, _, _ = fit_and_select(p, name, seed, cfg)

    raw_cols = list(task.X.columns)
    mj = logistic_to_json(p.pre, model, raw_cols)
    z_val, z_test = p.X["val"], p.X["test"]
    logit = lambda Z: Z @ np.array(mj["coef"]) + mj["intercept"]  # noqa: E731
    t_high = select_threshold(p.y["val"], logit(z_val), cfg["threshold"]["target_fpr"])
    t_review = lowest_threshold_at_fpr(p.y["val"], logit(z_val), cfg["bands"]["review_fpr"])
    t_review = min(t_review, t_high)

    ref = reference_stats(task.X.iloc[p.split.train], task.y.to_numpy()[p.split.train])
    test_eval = evaluate(p.y["test"], logit(z_test), t_high)  # test scored once, thresholds frozen
    band = (logit(z_test) >= t_review) & (logit(z_test) < t_high)
    in_review = {
        "benign": int((band & (p.y["test"] == 0)).sum()),
        "malware_like": int((band & (p.y["test"] == 1)).sum()),
    }
    sanity = json.loads(Path("artifacts/sanity.json").read_text())
    spike = json.loads(Path("artifacts/threeclass_spike.json").read_text())

    card = {
        "schema_version": 1,
        "model_name": "RansomGuard linear model", "model_type": name,
        "version": cfg["bundle"]["version"],
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "verdict_labels": cfg["bundle"]["verdict_labels"],
        "thresholds": {
            "score": "logit (log-odds of the malware-like class)",
            "malware_like_logit": t_high, "review_logit": t_review,
            "chosen_on": "validation",
            "rule": (
                f"malware-like: highest validation recall with validation FPR <= "
                f"{cfg['threshold']['target_fpr']}; review band starts at the most sensitive "
                f"threshold with validation FPR <= {cfg['bands']['review_fpr']}"
            ),
        },
        "input_contract": {
            "columns": raw_cols, "n_columns": len(raw_cols),
            "optional_columns": ["sample_id"], "ignored_if_present": ["Category", "Class"],
            "constant_in_training_and_unused": [
                c for c in raw_cols if c not in p.pre.feature_names_
            ],
        },
        "training": {
            "dataset": "CIC-MalMem-2022 (file malmem.csv)",
            "dataset_sha256": task.report["dataset_sha256"],
            "task": "Benign vs Ransomware (spyware/Trojan excluded from training)",
            "rows": task.report["rows_after_filter_and_dedupe"], "seed": seed,
            "grouping": "malware by executable id; benign row-level (decision 1)",
            "split": p.report["subsets"], "hyperparameters": params,
        },
        "selection": sel,
        "family_holdout_gate": hold[name],
        "known_limitations": LIMITATIONS,
        "internal_evaluation": {
            "internal_only": True,
            "note": "Seed-0 grouped test split. Do not display without the known limitations.",
            "test_at_malware_like_threshold": test_eval, "test_rows_in_review_band": in_review,
            "other_malware_flagged_as_ransomware": sanity["other_malware_flagged_as_ransomware"],
            "three_class_feasibility": {n: v["feasible"] for n, v in spike["primary"].items()},
        },
        "environment": {
            "python": platform.python_version(), "numpy": np.__version__,
            "scikit_learn_training_only": sklearn.__version__, "pandas": pd.__version__,
        },
    }
    write_bundle(Path(out), mj, ref, card)
    print(f"bundle written to {out}: threshold logit {t_high:.3f}, review {t_review:.3f}")
    print("test:", {k: round(test_eval[k], 4) for k in ("recall", "fpr", "precision", "f1")},
          "review-band rows:", in_review)


if __name__ == "__main__":
    main()
