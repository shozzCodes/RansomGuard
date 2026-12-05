"""Phase 1 data audit for CIC-MalMem-2022.

Usage: python -m ml.audit [path/to/file.csv] [--out docs/data_audit.md]
Read-only: it never modifies the data. Prints findings and writes a markdown report.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pandas as pd

LABEL_COL = "Class"
CATEGORY_COL = "Category"
# Verified on the real file: "Benign" or "<Type>-<Family>-<executable id>-<run>.raw"
# e.g. "Ransomware-Maze-3cb9...c8-3.raw". The id is a hash/name of the executable and the
# trailing number is the memory-dump index of that run (about 10 dumps per executable).
MALWARE_RE = re.compile(
    r"^(?P<type>Ransomware|Spyware|Trojan)-(?P<family>[^-]+)-(?P<exe>.+)-(?P<run>\d+)\.raw\s*$"
)


def parse_category(value: str) -> tuple[str, str | None, str | None, int | None]:
    """Return (type, family, executable_id, run). 'Benign' -> ('Benign', None, None, None)."""
    v = str(value).strip()
    if v == "Benign":
        return ("Benign", None, None, None)
    m = MALWARE_RE.match(v)
    if not m:
        return ("UNPARSED", None, None, None)
    return (m.group("type"), m.group("family"), m.group("exe"), int(m.group("run")))


def audit(df: pd.DataFrame) -> dict:
    feats = [c for c in df.columns if c not in (CATEGORY_COL, LABEL_COL)]
    n_missing = int(df.isna().sum().sum())  # before helper columns are added
    parsed = df[CATEGORY_COL].map(parse_category)
    df = df.assign(
        _type=parsed.map(lambda t: t[0]),
        _family=parsed.map(lambda t: t[1]),
        _exe=parsed.map(lambda t: t[2]),
    )

    num = df[feats].apply(pd.to_numeric, errors="coerce")
    dup_mask = df.duplicated(subset=feats, keep="first")
    # same features, different label -> label conflict
    grp = df.groupby(feats, dropna=False)[LABEL_COL].nunique()
    conflicts = int((grp > 1).sum())

    return {
        "shape": df.shape,
        "n_features": len(feats),
        "class_counts": df[LABEL_COL].value_counts().to_dict(),
        "type_counts": df["_type"].value_counts().to_dict(),
        "family_counts": {
            f"{t}/{f}": int(n)
            for (t, f), n in df[df._type != "Benign"].groupby(["_type", "_family"]).size().items()
        },
        "executables_per_family": {
            f"{t}/{f}": int(n)
            for (t, f), n in df[df._type != "Benign"]
            .groupby(["_type", "_family"])["_exe"]
            .nunique()
            .items()
        },
        "dumps_per_executable": (
            df[df._exe.notna()].groupby("_exe").size().describe().round(2).to_dict()
        ),
        "exe_shared_across_families": int(
            (df[df._exe.notna()].groupby("_exe")["_family"].nunique() > 1).sum()
        ),
        "benign_has_group_id": False,
        "missing_total": n_missing,
        "non_numeric_after_coerce": int(num.isna().sum().sum()),
        "constant_cols": [c for c in feats if df[c].nunique(dropna=False) <= 1],
        "negative_cols": [c for c in feats if (num[c] < 0).any()],
        "dup_rows": int(dup_mask.sum()),
        "dup_by_type": {k: int(v) for k, v in df.loc[dup_mask, "_type"].value_counts().items()},
        "label_conflicts": conflicts,
        "unparsed": int((df["_type"] == "UNPARSED").sum()),
        "id_like_cols": [c for c in feats if re.search(r"(^|\.)(id|pid|name|hash|file)$", c, re.I)],
        "class_vs_type": {
            str(k): {str(a): int(b) for a, b in v.items()}
            for k, v in pd.crosstab(df[LABEL_COL], df["_type"]).to_dict().items()
        },
        "dup_within_same_exe": int(
            df[dup_mask & df._exe.notna()].duplicated(subset=["_exe"], keep=False).sum()
        ),
        "ransomware_rows": int((df._type == "Ransomware").sum()),
        "benign_rows": int((df._type == "Benign").sum()),
        "ransomware_dup_rows": int((dup_mask & (df._type == "Ransomware")).sum()),
        "benign_dup_rows": int((dup_mask & (df._type == "Benign")).sum()),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default="data/raw/malmem.csv")
    ap.add_argument("--out", default="docs/data_audit_raw.json")
    args = ap.parse_args()
    df = pd.read_csv(args.csv)
    res = audit(df)
    import json

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(res, indent=2, default=str))
    for k, v in res.items():
        print(f"{k}: {v}")


if __name__ == "__main__":
    main()
