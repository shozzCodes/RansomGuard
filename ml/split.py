"""Leakage-aware splitting (paper section 4.6).

Primary split: stratified 70/15/15, grouped so that no group appears in two subsets.
Groups are executables (malware) or single rows (benign). Supplementary split:
leave-one-family-out for ransomware.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

SUBSETS = ("train", "val", "test")


@dataclass
class Split:
    train: np.ndarray  # positional indices
    val: np.ndarray
    test: np.ndarray

    def __getitem__(self, name: str) -> np.ndarray:
        return getattr(self, name)

    def sizes(self) -> dict[str, int]:
        return {s: int(len(self[s])) for s in SUBSETS}


def grouped_stratified_split(
    y: pd.Series | np.ndarray,
    groups: pd.Series | np.ndarray,
    ratios: tuple[float, float, float] = (0.70, 0.15, 0.15),
    seed: int = 0,
) -> Split:
    """Assign whole groups to subsets, class by class, to track the target ratios."""
    y = np.asarray(y)
    g = np.asarray(groups).astype(str)
    df = pd.DataFrame({"y": y, "g": g, "pos": np.arange(len(y))})
    mixed = df.groupby("g")["y"].nunique()
    if (mixed > 1).any():
        raise ValueError(f"{int((mixed > 1).sum())} groups contain more than one class")

    rng = np.random.default_rng(seed)
    assigned: dict[str, list[int]] = {s: [] for s in SUBSETS}
    for cls in sorted(df["y"].unique()):
        sub = df[df["y"] == cls]
        members = sub.groupby("g")["pos"].apply(list).sort_index()  # group -> row positions
        order = rng.permutation(len(members))
        targets = np.array(ratios) * len(sub)
        counts = np.zeros(3)
        for i in order:
            k = int(np.argmax(targets - counts))  # subset furthest below its target
            assigned[SUBSETS[k]].extend(members.iloc[i])
            counts[k] += len(members.iloc[i])
    return Split(*(np.sort(np.array(assigned[s], dtype=int)) for s in SUBSETS))


def assert_valid_split(split: Split, groups: pd.Series | np.ndarray, n_rows: int) -> None:
    """Raise if subsets overlap, miss rows, or share a group."""
    g = np.asarray(groups).astype(str)
    allpos = np.concatenate([split.train, split.val, split.test])
    if len(allpos) != len(set(allpos.tolist())):
        raise AssertionError("a row appears in more than one subset")
    if len(allpos) != n_rows:
        raise AssertionError(f"split covers {len(allpos)} of {n_rows} rows")
    sets = {s: set(g[split[s]].tolist()) for s in SUBSETS}
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        shared = sets[a] & sets[b]
        if shared:
            raise AssertionError(f"{len(shared)} groups shared between {a} and {b}")


def family_holdout_split(
    meta: pd.DataFrame, primary: Split, holdout_family: str
) -> tuple[Split, dict]:
    """Train/val without `holdout_family`; test = that family + benign rows of the primary test.

    Rows of other families whose executable id also occurs in the held-out family are removed
    from train/val so that no executable crosses the boundary (kept together policy: they are
    never moved into train; nothing is deleted from the held-out family).
    """
    fam = meta["family"].to_numpy()
    exe = meta["exe_id"].to_numpy()
    if holdout_family not in set(fam.tolist()):
        raise ValueError(f"unknown family {holdout_family!r}")
    hold_mask = fam == holdout_family
    hold_exes = set(exe[hold_mask].tolist())
    blocked = hold_mask | np.array([e in hold_exes for e in exe])
    train = primary.train[~blocked[primary.train]]
    val = primary.val[~blocked[primary.val]]
    benign_test = primary.test[(meta["type"].to_numpy()[primary.test] == "Benign")]
    test = np.sort(np.concatenate([benign_test, np.flatnonzero(hold_mask)]))
    info = {
        "holdout_family": holdout_family,
        "holdout_rows": int(hold_mask.sum()),
        "removed_from_train_val_shared_exe": int(
            (blocked & ~hold_mask)[np.concatenate([primary.train, primary.val])].sum()
        ),
    }
    return Split(train, val, test), info
