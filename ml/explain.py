"""Reference statistics for explanations and the input-range check (written into the bundle)."""

from __future__ import annotations

import numpy as np
import pandas as pd


def reference_stats(X_train: pd.DataFrame, y_train: np.ndarray) -> dict:
    """Per raw feature: training range/percentiles (all train rows) and benign median/MAD."""
    benign = X_train[np.asarray(y_train) == 0]
    out = {}
    for c in X_train.columns:
        col = X_train[c].to_numpy(float)
        med = float(np.median(benign[c]))
        mad = float(np.median(np.abs(benign[c].to_numpy(float) - med)) * 1.4826)
        out[c] = {
            "min": float(col.min()),
            "max": float(col.max()),
            "p0_1": float(np.percentile(col, 0.1)),
            "p99_9": float(np.percentile(col, 99.9)),
            "benign_median": med,
            "benign_mad": mad,
        }
    return {"schema_version": 1, "n_train_rows": int(len(X_train)), "features": out}
