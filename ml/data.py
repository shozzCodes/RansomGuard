"""Load the dataset and build the Benign-vs-Ransomware task table.

Rules (docs/data_audit.md): the label comes from Category, not Class; malware rows are grouped by
executable id; benign rows have no id and become one group per row (user decision).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

from ml.audit import CATEGORY_COL, LABEL_COL, parse_category


@dataclass
class TaskData:
    X: pd.DataFrame  # numeric features only
    y: pd.Series  # 1 = ransomware, 0 = benign
    meta: pd.DataFrame  # type, family, exe_id, run, group, source_row
    report: dict = field(default_factory=dict)


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_task(
    csv_path: str | Path, positive: str = "Ransomware", dedupe: bool = True
) -> TaskData:
    df = pd.read_csv(csv_path)
    missing = [c for c in (CATEGORY_COL, LABEL_COL) if c not in df.columns]
    if missing:
        raise ValueError(f"dataset is missing required columns: {missing}")
    feats = [c for c in df.columns if c not in (CATEGORY_COL, LABEL_COL)]

    parsed = df[CATEGORY_COL].map(parse_category)
    meta = pd.DataFrame(parsed.tolist(), columns=["type", "family", "exe_id", "run"])
    meta["source_row"] = range(len(df))
    if (meta["type"] == "UNPARSED").any():
        bad = df.loc[meta["type"] == "UNPARSED", CATEGORY_COL].head(3).tolist()
        raise ValueError(f"unparseable Category values, e.g. {bad}")

    X = df[feats].apply(pd.to_numeric, errors="raise").astype(float)
    keep = meta["type"].isin(["Benign", positive]).to_numpy()
    n_other_excluded = int((~keep).sum())
    X, meta = X[keep].reset_index(drop=True), meta[keep].reset_index(drop=True)

    n_dupes = {}
    if dedupe:
        dup = X.duplicated(keep="first")
        n_dupes = {str(k): int(v) for k, v in meta.loc[dup, "type"].value_counts().items()}
        X, meta = X[~dup].reset_index(drop=True), meta[~dup].reset_index(drop=True)

    y = (meta["type"] == positive).astype(int).rename("y")
    # Malware: one group per executable. Benign: one group per row (no session assumption).
    meta["group"] = [
        f"exe:{e}" if t != "Benign" else f"benign_row:{r}"
        for t, e, r in zip(meta["type"], meta["exe_id"], meta["source_row"], strict=True)
    ]
    exe_fams = meta[meta.type != "Benign"].groupby("exe_id")["family"].nunique()
    report = {
        "rows_after_filter_and_dedupe": len(X),
        "n_features": len(feats),
        "excluded_other_types": n_other_excluded,
        "duplicates_removed_by_type": n_dupes,
        "positives": int(y.sum()),
        "negatives": int((1 - y).sum()),
        "executables": int(meta.loc[y == 1, "exe_id"].nunique()),
        "executables_spanning_multiple_families": int((exe_fams > 1).sum()),
        "benign_grouping": "row",
        "malware_grouping": "executable_id",
        "dataset_sha256": file_sha256(csv_path),
    }
    return TaskData(X=X, y=y, meta=meta, report=report)
