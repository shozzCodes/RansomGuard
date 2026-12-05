"""Feasibility spike: can Benign / Ransomware / Other-malware be told apart? (internal)

Criteria fixed BEFORE running (mean over seeds 0-2, grouped split, never tuned on test):
  F1. Ransomware-vs-other-malware AUC (malware rows only)            >= 0.95
  F2. Ransomware recall (3-class argmax)                              >= 0.95
  F3. Other malware predicted as ransomware (3-class argmax)          <= 0.05
  F4. Unseen OTHER-malware family predicted as ransomware (leave-one-other-family-out):
      mean over the 10 families <= 0.10 and worst family <= 0.25
All four must hold for the 3-class model (option B) to count as feasible.
Executable ids shared across types stay together (mixed groups are allowed here, stratified by the
group's highest-priority class: ransomware > other > benign).
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, roc_auc_score

from ml.audit import CATEGORY_COL, LABEL_COL, parse_category
from ml.config import load_config
from ml.models import make_estimator
from ml.preprocess import Preprocessor
from ml.split import grouped_stratified_split

CLASSES = ["Benign", "Ransomware", "Other"]
MODELS = (("logistic_regression", {"C": 1}), ("random_forest", {"n_estimators": 100}))


def load3(path: str):
    raw = pd.read_csv(path)
    feats = [c for c in raw.columns if c not in (CATEGORY_COL, LABEL_COL)]
    p = raw[CATEGORY_COL].map(parse_category)
    meta = pd.DataFrame(p.tolist(), columns=["type", "family", "exe_id", "run"])
    X = raw[feats].astype(float)
    dup = X.duplicated(keep="first").to_numpy()
    X, meta = X[~dup].reset_index(drop=True), meta[~dup].reset_index(drop=True)
    y = meta["type"].map({"Benign": 0, "Ransomware": 1, "Spyware": 2, "Trojan": 2}).to_numpy()
    group = np.where(meta["type"] == "Benign", "b" + meta.index.astype(str), "e" + meta["exe_id"])
    strat = pd.Series(y).groupby(group).transform(
        lambda s: 1 if (s == 1).any() else int(s.iloc[0])
    ).to_numpy()
    return X, y, meta, group, strat


def fit_predict(name, params, Xtr, ytr, Xte, seed, cfg=None):
    pre = Preprocessor().fit(Xtr)
    m = make_estimator(name, params, seed).fit(pre.transform(Xtr), ytr)
    return m.predict_proba(pre.transform(Xte))  # columns = classes 0,1,2


def main() -> dict:
    cfg = load_config()
    X, y, meta, group, strat = load3(cfg["dataset"]["path"])
    criteria = __doc__.split("\n\n")[1].strip()
    res: dict = {"criteria": criteria, "primary": {}, "other_family_holdout": {}}
    for name, params in MODELS:
        per_seed = []
        for seed in (0, 1, 2):
            sp = grouped_stratified_split(strat, group, (0.70, 0.15, 0.15), seed)
            tr, te = sp.train, sp.test
            proba = fit_predict(name, params, X.iloc[tr], y[tr], X.iloc[te], seed)
            pred, yt = proba.argmax(1), y[te]
            mal = yt > 0
            pair = proba[mal, 1] / (proba[mal, 1] + proba[mal, 2] + 1e-12)
            per_seed.append({
                "macro_f1": float(f1_score(yt, pred, average="macro")),
                "pairwise_auc_ransomware_vs_other": float(roc_auc_score(yt[mal] == 1, pair)),
                "ransomware_recall": float((pred[yt == 1] == 1).mean()),
                "other_pred_as_ransomware": float((pred[yt == 2] == 1).mean()),
                "benign_pred_as_malware": float((pred[yt == 0] > 0).mean()),
                "n_test": {c: int((yt == i).sum()) for i, c in enumerate(CLASSES)},
            })
        res["primary"][name] = {
            "per_seed": per_seed,
            "mean": {k: round(float(np.mean([s[k] for s in per_seed])), 4)
                     for k in per_seed[0] if k != "n_test"},
        }

        fam_res = {}
        other_fams = sorted(set(meta.loc[meta["type"].isin(["Spyware", "Trojan"]), "family"]))
        for fam in other_fams:
            hold = (meta["family"] == fam).to_numpy()
            hold_exes = set(meta.loc[hold, "exe_id"])
            blocked = hold | meta["exe_id"].isin(hold_exes).to_numpy()
            sp = grouped_stratified_split(strat, group, (0.70, 0.15, 0.15), 0)
            tr = sp.train[~blocked[sp.train]]
            proba = fit_predict(name, params, X.iloc[tr], y[tr], X.iloc[np.flatnonzero(hold)], 0)
            pred = proba.argmax(1)
            fam_res[fam] = {
                "rows": int(hold.sum()),
                "pred_ransomware": round(float((pred == 1).mean()), 4),
                "pred_other": round(float((pred == 2).mean()), 4),
                "pred_benign": round(float((pred == 0).mean()), 4),
            }
        vals = [v["pred_ransomware"] for v in fam_res.values()]
        res["other_family_holdout"][name] = {
            "per_family": fam_res,
            "mean_pred_ransomware": round(float(np.mean(vals)), 4),
            "worst_pred_ransomware": round(float(max(vals)), 4),
        }

        m, h = res["primary"][name]["mean"], res["other_family_holdout"][name]
        res["primary"][name]["criteria_met"] = {
            "F1_pairwise_auc>=0.95": m["pairwise_auc_ransomware_vs_other"] >= 0.95,
            "F2_ransomware_recall>=0.95": m["ransomware_recall"] >= 0.95,
            "F3_other_as_ransomware<=0.05": m["other_pred_as_ransomware"] <= 0.05,
            "F4_unseen_other_family<=0.10_mean_and_<=0.25_worst": (
                h["mean_pred_ransomware"] <= 0.10 and h["worst_pred_ransomware"] <= 0.25
            ),
        }
        res["primary"][name]["feasible"] = all(res["primary"][name]["criteria_met"].values())
    Path("artifacts/threeclass_spike.json").write_text(json.dumps(res, indent=2))
    return res


if __name__ == "__main__":
    r = main()
    for n in r["primary"]:
        print(n, r["primary"][n]["mean"])
        h = r["other_family_holdout"][n]
        print("  unseen other family -> ransomware: mean", h["mean_pred_ransomware"],
              "worst", h["worst_pred_ransomware"])
        print("  criteria:", r["primary"][n]["criteria_met"],
              "FEASIBLE" if r["primary"][n]["feasible"] else "NOT feasible")
