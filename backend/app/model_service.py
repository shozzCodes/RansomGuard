"""Loads the model bundle (artifacts/model) and scores records. Implements docs/model_bundle.md.

Does not import anything from `ml/`. Fails closed: any integrity/schema problem leaves the service
unavailable instead of serving a possibly tampered model.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

FILES = ("model.json", "reference_stats.json", "model_card.json")


class BundleError(Exception):
    pass


SUMMARY = {
    "malware_like": "These features differ most from typical benign samples and pushed the score up.",
    "review": "The score is between the review and malware-like thresholds; these features pushed it up.",
    "low": "Nothing pushed the score past the review threshold.",
}


def _sigmoid(x: float) -> float:
    return float(1.0 / (1.0 + np.exp(-np.clip(x, -60, 60))))


@dataclass
class Score:
    logit: float
    probability: float
    verdict_key: str
    verdict_label: str
    explanation: dict
    out_of_range: list[str]


class ModelService:
    def __init__(self, bundle_dir: str, dictionary_path: str, unusual_min: int = 3) -> None:
        self.unusual_min = unusual_min
        self.available = False
        self.reason = "not loaded"
        try:
            self._load(Path(bundle_dir), Path(dictionary_path))
            self.available, self.reason = True, "ok"
        except (BundleError, OSError, KeyError, ValueError, TypeError) as e:
            self.reason = f"{type(e).__name__}"  # no paths or values in the public reason
            self.error_detail = str(e)  # for server logs only

    # ------------------------------------------------------------------ loading
    def _load(self, d: Path, dict_path: Path) -> None:
        manifest = json.loads((d / "manifest.json").read_text())["sha256"]
        raw = {}
        for name in FILES:
            blob = (d / name).read_bytes()
            if hashlib.sha256(blob).hexdigest() != manifest.get(name):
                raise BundleError(f"integrity check failed for {name}")
            raw[name] = json.loads(blob)
        m, ref, card = raw["model.json"], raw["reference_stats.json"], raw["model_card.json"]
        if m.get("type") != "logistic_regression":
            raise BundleError("unsupported model type")
        self.cols = list(m["feature_columns"])
        idx = np.array(m["used_idx"], dtype=int)
        self.idx = idx
        self.mean = np.array(m["scaler_mean"], float)
        self.scale = np.array(m["scaler_scale"], float)
        self.coef = np.array(m["coef"], float)
        self.intercept = float(m["intercept"])
        k = len(idx)
        if not (len(self.mean) == len(self.scale) == len(self.coef) == k) or len(set(self.cols)) != len(self.cols):
            raise BundleError("inconsistent model dimensions")
        if idx.min() < 0 or idx.max() >= len(self.cols) or (self.scale <= 0).any():
            raise BundleError("invalid model parameters")
        self.names = [self.cols[i] for i in idx]
        self.ref = ref["features"]
        self.lo = np.array([self.ref[c]["min"] for c in self.cols])
        self.hi = np.array([self.ref[c]["max"] for c in self.cols])
        self.card = card
        th = card["thresholds"]
        self.t_high_default = float(th["malware_like_logit"])
        self.t_high, self.t_review = self.t_high_default, float(th["review_logit"])  # t_high may be overridden
        self.labels = card["verdict_labels"]
        self.version = card["version"]
        self.limitations = list(card["known_limitations"])
        fd = json.loads(dict_path.read_text())["features"]
        missing = [c for c in self.cols if c not in fd]
        if missing:
            raise BundleError("feature dictionary incomplete")
        self.fdict = fd

    OVERRIDE_SPAN = 20.0  # an override may raise the malware-like cutoff by at most this many log-odds

    def override_range(self) -> tuple[float, float]:
        return self.t_review, self.t_high_default + self.OVERRIDE_SPAN

    def set_threshold_override(self, value: float | None) -> None:
        """Applies to scans created from now on; stored scans keep the threshold they were scored with."""
        self.t_high = self.t_high_default if value is None else float(value)

    # ------------------------------------------------------------------ scoring
    def _verdict(self, logit: float) -> tuple[str, str]:
        key = "malware_like" if logit >= self.t_high else "review" if logit >= self.t_review else "low"
        return key, self.labels[{"malware_like": "high", "review": "review", "low": "low"}[key]]

    def _describe(self, j: int, x: np.ndarray, z: np.ndarray, c: np.ndarray) -> dict:
        n = self.names[j]
        fd, ref = self.fdict[n], self.ref[n]
        value, typical = float(x[self.idx[j]]), ref["benign_median"]
        direction = "higher" if value > typical else "lower" if value < typical else "same"
        return {
            "feature": n, "label": fd["label"], "description": fd["description"], "group": fd["group"],
            "value": value, "benign_typical": typical, "direction": direction,
            "contribution": float(c[j]), "z_score": float(z[j]),
        }

    def score_matrix(self, X: np.ndarray) -> np.ndarray:
        """Logits for rows in canonical column order (used by batch scanning in Phase 6)."""
        return ((X[:, self.idx] - self.mean) / self.scale) @ self.coef + self.intercept

    def score_one(self, features: dict[str, float], top_up: int = 5, top_down: int = 3) -> Score:
        if not self.available:
            raise BundleError("model unavailable")
        x = np.array([features[c] for c in self.cols], float)
        z = (x[self.idx] - self.mean) / self.scale
        c = z * self.coef
        logit = float(c.sum() + self.intercept)
        key, label = self._verdict(logit)
        # A "low" record was not pushed over any threshold, so listing features that nudged the score
        # upward would read as reasons for suspicion that do not exist. Only explain what raised it
        # when the verdict is review or malware-like.
        up = [j for j in np.argsort(-c)[:top_up] if c[j] > 0] if key != "low" else []
        down = [j for j in np.argsort(c)[:top_down] if c[j] < 0]
        oor = [self.cols[j] for j in np.flatnonzero((x < self.lo) | (x > self.hi))]
        return Score(
            logit, _sigmoid(logit), key, label,
            {"summary": SUMMARY[key],
             "raises_score": [self._describe(j, x, z, c) for j in up],
             "lowers_score": [self._describe(j, x, z, c) for j in down]},
            oor,
        )

    def feature_catalog(self) -> dict:
        """Everything the UI needs to label, group and sanity-check the 55 inputs."""
        feats, groups = [], []
        for c in self.cols:
            fd, ref = self.fdict[c], self.ref[c]
            if fd["group"] not in groups:
                groups.append(fd["group"])
            feats.append({"name": c, "label": fd["label"], "description": fd["description"], "group": fd["group"],
                          "typical": ref["benign_median"], "min": ref["min"], "max": ref["max"]})
        return {"groups": groups, "features": feats}

    # ------------------------------------------------------------------ public info
    def info(self) -> dict:
        if not self.available:
            return {"available": False, "advisory": "Decision-support triage only. Not antivirus or EDR."}
        c = self.card
        return {
            "available": self.available, "version": self.version, "created_utc": c["created_utc"],
            "verdict_labels": self.labels,
            "thresholds": {"malware_like_logit": self.t_high, "review_logit": self.t_review,
                           "malware_like_logit_default": self.t_high_default,
                           "override_active": self.t_high != self.t_high_default,
                           "malware_like_probability": _sigmoid(self.t_high),
                           "review_probability": _sigmoid(self.t_review)},
            "training": {"dataset": c["training"]["dataset"], "task": c["training"]["task"]},
            "input_contract": {"columns": self.cols, "optional_columns": ["sample_id"],
                               "ignored_if_present": c["input_contract"]["ignored_if_present"]},
            "known_limitations": c["known_limitations"],
            "advisory": "Decision-support triage only. Not antivirus or EDR.",
        }
