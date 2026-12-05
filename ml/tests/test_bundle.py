import json
import os
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression

from ml.bundle import LinearScorer, verify_bundle, write_bundle
from ml.evaluate import lowest_threshold_at_fpr, select_threshold
from ml.explain import reference_stats
from ml.export import logistic_to_json
from ml.preprocess import Preprocessor

ROOT = Path(__file__).resolve().parents[2]
LABELS = {
    "high": "Malware-like profile",
    "review": "Needs review",
    "low": "No malware indicators found",
}


def _fixture(tmp):
    rng = np.random.default_rng(0)
    n = 600
    y = (rng.random(n) > 0.7).astype(int)
    X = pd.DataFrame(rng.normal(0, 1, (n, 6)) + y[:, None] * 1.5, columns=list("abcdef"))
    X["const"] = 3.0  # constant column must be handled
    pre = Preprocessor().fit(X)
    Z = pre.transform(X)
    lr = LogisticRegression(max_iter=1000).fit(Z, y)
    mj = logistic_to_json(pre, lr, list(X.columns))
    s = Z @ lr.coef_[0] + lr.intercept_[0]
    t_hi = select_threshold(y, s, 0.05)
    t_rv = min(lowest_threshold_at_fpr(y, s, 0.2), t_hi)
    th = {"malware_like_logit": t_hi, "review_logit": t_rv}
    card = {"thresholds": th, "verdict_labels": LABELS}
    write_bundle(Path(tmp), mj, reference_stats(X, y), card)
    return X, y, pre, lr, t_hi, t_rv


def test_scorer_matches_sklearn_exactly():
    with tempfile.TemporaryDirectory() as d:
        X, y, pre, lr, *_ = _fixture(d)
        sc = LinearScorer.load(d)
        ref = pre.transform(X) @ lr.coef_[0] + lr.intercept_[0]
        assert np.allclose(sc.logit(X), ref, atol=1e-9)
        assert np.allclose(sc.probability(X), lr.predict_proba(pre.transform(X))[:, 1], atol=1e-9)
        assert np.allclose(sc.logit(X.sample(frac=1, axis=1, random_state=1)), ref, atol=1e-9)


def test_contributions_sum_with_intercept_to_logit():
    with tempfile.TemporaryDirectory() as d:
        X, *_ = _fixture(d)
        sc = LinearScorer.load(d)
        assert np.allclose(sc.contributions(X).sum(1) + sc.intercept, sc.logit(X), atol=1e-9)
        top = sc.top_features(X.iloc[[0]], k=3)
        assert len(top) == 3 and top[0]["contribution"] >= top[1]["contribution"]


def test_verdict_bands_follow_thresholds():
    with tempfile.TemporaryDirectory() as d:
        *_, t_hi, t_rv = _fixture(d)
        sc = LinearScorer.load(d)
        v = sc.verdict(np.array([t_hi + 1, t_hi, (t_hi + t_rv) / 2, t_rv, t_rv - 1]))
        assert v[0] == v[1] == LABELS["high"]
        assert v[4] == LABELS["low"]
        assert v[3] == LABELS["review"] if t_rv < t_hi else True


def test_tampered_bundle_is_rejected():
    with tempfile.TemporaryDirectory() as d:
        _fixture(d)
        verify_bundle(Path(d))
        p = Path(d) / "model.json"
        m = json.loads(p.read_text())
        m["intercept"] += 0.001
        p.write_text(json.dumps(m))
        try:
            LinearScorer.load(d)
        except ValueError as e:
            assert "integrity" in str(e)
        else:
            raise AssertionError("tampering not detected")


def test_missing_file_and_bad_input_rejected():
    with tempfile.TemporaryDirectory() as d:
        X, *_ = _fixture(d)
        sc = LinearScorer.load(d)
        for bad in (X.drop(columns=["a"]), X.assign(extra=1.0), X.assign(a=np.nan)):
            try:
                sc.logit(bad)
            except ValueError:
                continue
            raise AssertionError("bad input accepted")
        os.remove(Path(d) / "model_card.json")
        try:
            verify_bundle(Path(d))
        except ValueError as e:
            assert "missing" in str(e)
        else:
            raise AssertionError("missing file accepted")


def test_out_of_range_detection():
    with tempfile.TemporaryDirectory() as d:
        X, *_ = _fixture(d)
        sc = LinearScorer.load(d)
        row = X.iloc[[0]].copy()
        row["a"] = X["a"].max() + 100
        assert sc.out_of_range(row) == [["a"]]
        assert sc.out_of_range(X.iloc[[0]]) == [[]]


def test_lowest_threshold_is_more_sensitive_and_respects_fpr():
    rng = np.random.default_rng(0)
    y = np.r_[np.zeros(1000), np.ones(200)].astype(int)
    s = np.r_[rng.normal(0, 1, 1000), rng.normal(6, 1, 200)]  # perfectly separable
    hi, lo = select_threshold(y, s, 0.01), lowest_threshold_at_fpr(y, s, 0.02)
    assert lo < hi  # the review band is not empty even when recall is already 1.0
    assert ((s[y == 0] >= lo).mean()) <= 0.02


def test_real_bundle_reproduces_recorded_test_result():
    bundle, data = ROOT / "artifacts" / "model", ROOT / "data" / "raw" / "malmem.csv"
    if not (bundle.exists() and data.exists()):
        raise unittest.SkipTest("bundle or dataset not present")
    from ml.config import load_config
    from ml.data import load_task
    from ml.prepare import build

    cfg, sc = load_config(), LinearScorer.load(bundle)
    task = load_task(data)
    p = build(task, cfg, cfg["bundle"]["seed"])
    X_test = task.X.iloc[p.split.test]
    pred = sc.logit(X_test) >= sc.t_high
    y = task.y.to_numpy()[p.split.test]
    rec = json.loads((bundle / "model_card.json").read_text())["internal_evaluation"]
    ev = rec["test_at_malware_like_threshold"]
    assert abs((pred[y == 1]).mean() - ev["recall"]) < 1e-12
    assert abs((pred[y == 0]).mean() - ev["fpr"]) < 1e-12
