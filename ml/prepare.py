"""Orchestrate: load -> group -> split -> fit preprocessing on train only -> report.

Usage: python -m ml.prepare [--seed 0] [--holdout Conti] [--csv path]
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from ml.config import load_config
from ml.data import TaskData, load_task
from ml.preprocess import Preprocessor
from ml.split import (
    SUBSETS,
    Split,
    assert_valid_split,
    family_holdout_split,
    grouped_stratified_split,
)


@dataclass
class Prepared:
    X: dict[str, np.ndarray]
    y: dict[str, np.ndarray]
    meta: dict[str, pd.DataFrame]
    pre: Preprocessor
    split: Split
    report: dict


def build(task: TaskData, cfg: dict, seed: int, holdout_family: str | None = None) -> Prepared:
    s = cfg["split"]
    split = grouped_stratified_split(
        task.y, task.meta["group"], (s["train"], s["val"], s["test"]), seed
    )
    assert_valid_split(split, task.meta["group"], len(task.y))
    extra: dict = {}
    if holdout_family:
        split, extra = family_holdout_split(task.meta, split, holdout_family)
        # train/val/test no longer cover all rows by design; still check group isolation
        g = task.meta["group"].astype(str).to_numpy()
        sets = {k: set(g[split[k]].tolist()) for k in SUBSETS}
        pairs = ("train", "test"), ("val", "test"), ("train", "val")
        if any(sets[a] & sets[b] for a, b in pairs):
            raise AssertionError("group overlap in family hold-out split")

    pre = Preprocessor(cfg["preprocess"]["corr_threshold"]).fit(task.X.iloc[split.train])
    X = {k: pre.transform(task.X.iloc[split[k]]) for k in SUBSETS}
    y = {k: task.y.to_numpy()[split[k]] for k in SUBSETS}
    meta = {k: task.meta.iloc[split[k]].reset_index(drop=True) for k in SUBSETS}
    subsets = {
        k: {
            "rows": int(len(y[k])),
            "ransomware": int(y[k].sum()),
            "benign": int((1 - y[k]).sum()),
            "groups": int(meta[k]["group"].nunique()),
            "fraction_of_rows": round(len(y[k]) / len(task.y), 4),
        }
        for k in SUBSETS
    }
    report = {
        "seed": seed,
        "mode": f"family_holdout:{holdout_family}" if holdout_family else "primary",
        "task": task.report,
        "subsets": subsets,
        "group_overlap_check": "passed",
        "preprocessing": {
            "fitted_on_rows": pre.n_fit_rows_,
            "features_in": len(pre.input_columns_),
            "features_out": len(pre.feature_names_),
            "dropped_constant": pre.dropped_constant_,
            "dropped_correlated": pre.dropped_correlated_,
            "corr_threshold": pre.corr_threshold,
        },
        **extra,
    }
    return Prepared(X, y, meta, pre, split, report)


def prepare(
    csv_path: str | Path | None = None,
    seed: int = 0,
    holdout: str | None = None,
    cfg: dict | None = None,
) -> Prepared:
    cfg = cfg or load_config()
    task = load_task(
        csv_path or cfg["dataset"]["path"],
        positive=cfg["dataset"]["positive_class"],
        dedupe=cfg["task"]["dedupe_exact_feature_rows"],
    )
    return build(task, cfg, seed, holdout)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=None)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--holdout", default=None)
    ap.add_argument("--out", default="artifacts/split_report.json")
    a = ap.parse_args()
    p = prepare(a.csv, a.seed, a.holdout)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(p.report, indent=2))
    print(json.dumps(p.report, indent=2))


if __name__ == "__main__":
    main()
