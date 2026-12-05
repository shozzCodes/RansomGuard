"""Product model bundle: writer + reference scorer (see docs/model_bundle.md).

Bundle = plain JSON only (no pickle, no ML framework needed to serve it):
  model.json  reference_stats.json  model_card.json  manifest.json (sha256 of the other files)
The backend re-implements LinearScorer against this contract and verifies the manifest on startup.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

FILES = ("model.json", "reference_stats.json", "model_card.json")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_bundle(out: Path, model: dict, ref: dict, card: dict) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, obj in zip(FILES, (model, ref, card), strict=True):
        (out / name).write_text(json.dumps(obj, indent=2))
    manifest = {"schema_version": 1, "sha256": {n: _sha(out / n) for n in FILES}}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))


def verify_bundle(path: Path) -> None:
    """Raise if any file is missing or its hash differs from the manifest (fail closed)."""
    manifest = json.loads((path / "manifest.json").read_text())["sha256"]
    for name in FILES:
        if not (path / name).exists():
            raise ValueError(f"bundle file missing: {name}")
        if _sha(path / name) != manifest.get(name):
            raise ValueError(f"bundle integrity check failed for {name}")


class LinearScorer:
    """Scores raw feature frames with a logistic model stored as JSON."""

    def __init__(self, model: dict, ref: dict, card: dict) -> None:
        self.cols = model["feature_columns"]
        self.idx = np.array(model["used_idx"], dtype=int)
        self.names = [self.cols[i] for i in self.idx]
        self.mean = np.array(model["scaler_mean"], float)
        self.scale = np.array(model["scaler_scale"], float)
        self.coef = np.array(model["coef"], float)
        self.intercept = float(model["intercept"])
        self.ref, self.card = ref["features"], card
        self.t_high = card["thresholds"]["malware_like_logit"]
        self.t_review = card["thresholds"]["review_logit"]
        self.labels = card["verdict_labels"]

    @staticmethod
    def load(path: str | Path) -> LinearScorer:
        p = Path(path)
        verify_bundle(p)
        load = lambda n: json.loads((p / n).read_text())  # noqa: E731
        return LinearScorer(
            load("model.json"), load("reference_stats.json"), load("model_card.json")
        )

    def _z(self, df: pd.DataFrame) -> np.ndarray:
        missing = [c for c in self.cols if c not in df.columns]
        extra = [c for c in df.columns if c not in self.cols]
        if missing or extra:
            raise ValueError(f"column mismatch. missing={missing[:5]} unexpected={extra[:5]}")
        X = df[self.cols].to_numpy(float)
        if not np.isfinite(X).all():
            raise ValueError("feature values must be finite numbers")
        return (X[:, self.idx] - self.mean) / self.scale

    def logit(self, df: pd.DataFrame) -> np.ndarray:
        return self._z(df) @ self.coef + self.intercept

    def probability(self, df: pd.DataFrame) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-np.clip(self.logit(df), -60, 60)))

    def verdict(self, logit: np.ndarray) -> list[str]:
        return [
            self.labels["high"] if v >= self.t_high
            else self.labels["review"] if v >= self.t_review
            else self.labels["low"]
            for v in np.atleast_1d(logit)
        ]

    def contributions(self, df: pd.DataFrame) -> np.ndarray:
        """Log-odds contribution of each used feature; rows sum with the intercept to the logit."""
        return self._z(df) * self.coef

    def out_of_range(self, df: pd.DataFrame) -> list[list[str]]:
        """Features outside the min/max seen in training, per row."""
        lo = np.array([self.ref[c]["min"] for c in self.cols])
        hi = np.array([self.ref[c]["max"] for c in self.cols])
        X = df[self.cols].to_numpy(float)
        bad = (X < lo) | (X > hi)
        return [[self.cols[j] for j in np.flatnonzero(r)] for r in bad]

    def top_features(self, row: pd.DataFrame, k: int = 5) -> list[dict]:
        c = self.contributions(row)[0]
        z = self._z(row)[0]
        out = []
        for j in np.argsort(-c)[:k]:
            n = self.names[j]
            out.append({
                "feature": n, "contribution": float(c[j]), "value": float(row[n].iloc[0]),
                "benign_median": self.ref[n]["benign_median"], "z_score": float(z[j]),
            })
        return out
