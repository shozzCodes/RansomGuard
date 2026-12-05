"""Metrics (paper section 4.7) and validation-only threshold selection (section 3.5)."""

from __future__ import annotations

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)


def confusion(y: np.ndarray, pred: np.ndarray) -> dict[str, int]:
    y, pred = np.asarray(y).astype(int), np.asarray(pred).astype(int)
    return {
        "tn": int(((y == 0) & (pred == 0)).sum()),
        "fp": int(((y == 0) & (pred == 1)).sum()),
        "fn": int(((y == 1) & (pred == 0)).sum()),
        "tp": int(((y == 1) & (pred == 1)).sum()),
    }


def _div(a: float, b: float) -> float:
    return float(a / b) if b else 0.0


def metrics_from_confusion(c: dict[str, int]) -> dict[str, float]:
    tp, tn, fp, fn = c["tp"], c["tn"], c["fp"], c["fn"]
    precision, recall = _div(tp, tp + fp), _div(tp, tp + fn)
    return {
        "accuracy": _div(tp + tn, tp + tn + fp + fn),
        "precision": precision,
        "recall": recall,
        "f1": _div(2 * precision * recall, precision + recall),
        "fpr": _div(fp, fp + tn),
    }


def evaluate(y: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    """Positive prediction when score >= threshold. Ransomware is the positive class."""
    c = confusion(y, np.asarray(scores) >= threshold)
    out = {"threshold": float(threshold), "confusion": c, **metrics_from_confusion(c)}
    out["roc_auc"] = float(roc_auc_score(y, scores))
    out["pr_auc"] = float(average_precision_score(y, scores))
    return out


def select_threshold(y_val: np.ndarray, scores_val: np.ndarray, target_fpr: float) -> float:
    """Highest-recall threshold whose FPR on the VALIDATION set is <= target_fpr.

    Ties in recall go to the highest threshold (fewest alarms). Always feasible (t = +inf).
    """
    fpr, tpr, thr = roc_curve(y_val, scores_val)
    ok = np.flatnonzero(fpr <= target_fpr)
    best = ok[np.flatnonzero(tpr[ok] == tpr[ok].max())[0]]  # first = highest threshold
    t = float(thr[best])
    return t if np.isfinite(t) else float(np.max(scores_val) + 1.0)


def lowest_threshold_at_fpr(y_val: np.ndarray, scores_val: np.ndarray, target_fpr: float) -> float:
    """Most sensitive threshold with VALIDATION FPR <= target_fpr (used for the review band)."""
    fpr, _, thr = roc_curve(y_val, scores_val, drop_intermediate=False)
    last = np.flatnonzero(fpr <= target_fpr)[-1]
    t = float(thr[last])
    return t if np.isfinite(t) else float(np.max(scores_val) + 1.0)


def curve_points(y: np.ndarray, scores: np.ndarray, max_points: int = 200) -> dict:
    """Downsampled ROC and PR curves for the Results Explorer."""

    def thin(*arrs):
        n = len(arrs[0])
        idx = np.unique(np.linspace(0, n - 1, min(n, max_points)).astype(int))
        return [np.round(a[idx], 5).tolist() for a in arrs]

    fpr, tpr, _ = roc_curve(y, scores)
    prec, rec, _ = precision_recall_curve(y, scores)
    f, t = thin(fpr, tpr)
    p, r = thin(prec, rec)
    return {"roc": {"fpr": f, "tpr": t}, "pr": {"precision": p, "recall": r}}
