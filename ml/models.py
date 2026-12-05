"""Baseline classifiers (paper section 4.5). The ANN is added in Phase 4."""

from __future__ import annotations

import itertools
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from ml.ann import NumpyMLP

DISPLAY = {
    "logistic_regression": "Logistic Regression",
    "decision_tree": "Decision Tree",
    "random_forest": "Random Forest",
    "svm": "SVM (RBF)",
    "ann": "ANN (128-64-32)",
}


def make_estimator(name: str, params: dict[str, Any], seed: int):
    """All baselines use balanced class weights (ransomware is the minority class)."""
    if name == "logistic_regression":
        return LogisticRegression(
            class_weight="balanced", max_iter=2000, random_state=seed, **params
        )
    if name == "decision_tree":
        return DecisionTreeClassifier(class_weight="balanced", random_state=seed, **params)
    if name == "random_forest":
        return RandomForestClassifier(
            class_weight="balanced", random_state=seed, n_jobs=-1, **params
        )
    if name == "svm":
        return SVC(
            kernel="rbf", class_weight="balanced", cache_size=1000, random_state=seed, **params
        )
    if name == "ann":
        hidden = tuple(params.get("hidden", (128, 64, 32)))
        return NumpyMLP(seed=seed, **{**params, "hidden": hidden})
    raise ValueError(f"unknown model {name!r}")


def score(model, X: np.ndarray) -> np.ndarray:
    """Higher = more ransomware-like. Probability where available, else the SVM margin."""
    if hasattr(model, "predict_proba"):
        return model.predict_proba(X)[:, 1]
    return model.decision_function(X)


def default_threshold(name: str) -> float:
    return 0.0 if name == "svm" else 0.5


def expand_grid(grid: dict[str, list]) -> list[dict[str, Any]]:
    keys = list(grid)
    return [dict(zip(keys, vals, strict=True)) for vals in itertools.product(*grid.values())]
