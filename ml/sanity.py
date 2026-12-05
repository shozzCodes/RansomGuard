"""Sanity checks on the baseline results (internal). Writes artifacts/sanity.json.

1. Shuffled-label control: train on permuted labels. Test AUC should average ~0.5
   (a leaking pipeline would score near 1.0).
2. Single-feature separability: how well does ONE standardized feature separate the classes on test?
3. Family hold-out preview (Logistic Regression, Random Forest, seed 0). The full gate is Phase 4.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

from ml.config import load_config
from ml.data import load_task
from ml.evaluate import evaluate, select_threshold
from ml.models import make_estimator, score
from ml.prepare import build

FAMILIES = ["Ako", "Conti", "Maze", "Pysa", "Shade"]
MODELS = (("logistic_regression", {"C": 1}), ("random_forest", {"n_estimators": 200}))


def main(seed: int = 0) -> dict:
    cfg = load_config()
    task = load_task(cfg["dataset"]["path"], cfg["dataset"]["positive_class"], True)
    p = build(task, cfg, seed)
    names = p.pre.feature_names_
    out: dict = {"seed": seed}

    rng = np.random.default_rng(seed)
    shuffled = {}
    for name, params, n_rep in (
        ("logistic_regression", {"C": 1}, 20),
        ("random_forest", {"n_estimators": 100}, 5),
    ):
        vals = []
        for _ in range(n_rep):
            m = make_estimator(name, params, seed).fit(p.X["train"], rng.permutation(p.y["train"]))
            vals.append(float(roc_auc_score(p.y["test"], score(m, p.X["test"]))))
        shuffled[name] = {
            "repeats": n_rep,
            "mean": round(float(np.mean(vals)), 4),
            "min": round(min(vals), 4),
            "max": round(max(vals), 4),
        }
    out["shuffled_label_test_auc"] = shuffled

    aucs = {n: float(roc_auc_score(p.y["test"], p.X["test"][:, i])) for i, n in enumerate(names)}
    sep = sorted(((n, max(a, 1 - a)) for n, a in aucs.items()), key=lambda t: -t[1])
    out["single_feature_test_auc_top10"] = [(n, round(a, 4)) for n, a in sep[:10]]
    out["features_with_single_auc_ge_0.99"] = sum(a >= 0.99 for _, a in sep)
    out["features_with_single_auc_ge_0.95"] = sum(a >= 0.95 for _, a in sep)

    hold = {}
    thr_cfg = cfg["threshold"]["target_fpr"]
    for fam in FAMILIES:
        h = build(task, cfg, seed, holdout_family=fam)
        row = {}
        for name, params in MODELS:
            m = make_estimator(name, params, seed).fit(h.X["train"], h.y["train"])
            t = select_threshold(h.y["val"], score(m, h.X["val"]), thr_cfg)
            r = evaluate(h.y["test"], score(m, h.X["test"]), t)
            row[name] = {
                "recall_on_unseen_family": round(r["recall"], 4),
                "fpr": round(r["fpr"], 4),
            }
        hold[fam] = row
    out["family_holdout_preview"] = hold

    # How do models trained on Benign-vs-Ransomware treat OTHER malware (never seen in training)?
    import pandas as pd

    from ml.audit import CATEGORY_COL, LABEL_COL, parse_category

    raw = pd.read_csv(cfg["dataset"]["path"])
    types = raw[CATEGORY_COL].map(lambda v: parse_category(v)[0])
    other = raw[types.isin(["Spyware", "Trojan"])]
    feats = [c for c in raw.columns if c not in (CATEGORY_COL, LABEL_COL)]
    Xo = p.pre.transform(other[feats].astype(float))
    other_types = types[other.index].to_numpy()
    flagged = {}
    for name, params in MODELS:
        m = make_estimator(name, params, seed).fit(p.X["train"], p.y["train"])
        t = select_threshold(p.y["val"], score(m, p.X["val"]), thr_cfg)
        hit = score(m, Xo) >= t
        flagged[name] = {
            ty: round(float(hit[other_types == ty].mean()), 4) for ty in ("Spyware", "Trojan")
        }
    out["other_malware_flagged_as_ransomware"] = flagged

    Path("artifacts/sanity.json").write_text(json.dumps(out, indent=2))
    return out


if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
