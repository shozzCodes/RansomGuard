"""Preprocessing fitted on TRAIN ONLY: median impute -> drop constant -> (corr prune) -> scale."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler


class Preprocessor:
    def __init__(self, corr_threshold: float | None = None) -> None:
        self.corr_threshold = corr_threshold
        self.fitted = False

    def fit(self, X: pd.DataFrame) -> Preprocessor:
        self.input_columns_ = list(X.columns)
        self.imputer_ = SimpleImputer(strategy="median").fit(X)
        Xi = self.imputer_.transform(X)
        keep = Xi.std(axis=0) > 0
        names = self.input_columns_
        self.dropped_constant_ = [c for c, k in zip(names, keep, strict=True) if not k]
        cols = [i for i, k in enumerate(keep) if k]
        self.dropped_correlated_: list[str] = []
        if self.corr_threshold is not None:
            corr = np.abs(np.corrcoef(Xi[:, cols], rowvar=False))
            kept: list[int] = []
            for j in range(len(cols)):
                if all(corr[j, k] <= self.corr_threshold for k in kept):
                    kept.append(j)
                else:
                    self.dropped_correlated_.append(self.input_columns_[cols[j]])
            cols = [cols[j] for j in kept]
        self.keep_idx_ = cols
        self.feature_names_ = [self.input_columns_[i] for i in cols]
        self.scaler_ = StandardScaler().fit(Xi[:, cols])
        self.n_fit_rows_ = len(X)
        self.fitted = True
        return self

    def transform(self, X: pd.DataFrame) -> np.ndarray:
        if not self.fitted:
            raise RuntimeError("Preprocessor is not fitted")
        missing = [c for c in self.input_columns_ if c not in X.columns]
        extra = [c for c in X.columns if c not in self.input_columns_]
        if missing or extra:
            raise ValueError(f"column mismatch. missing={missing[:5]} unexpected={extra[:5]}")
        Xi = self.imputer_.transform(X[self.input_columns_])
        return self.scaler_.transform(Xi[:, self.keep_idx_])

    def fit_transform(self, X: pd.DataFrame) -> np.ndarray:
        return self.fit(X).transform(X)

    def save(self, path: str | Path) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path: str | Path) -> Preprocessor:
        return joblib.load(path)
