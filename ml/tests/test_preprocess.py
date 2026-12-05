import os
import tempfile

import numpy as np
import pandas as pd

from ml.preprocess import Preprocessor


def _frame(seed=0, n=200, shift=0.0):
    rng = np.random.default_rng(seed)
    return pd.DataFrame(
        {"a": rng.normal(shift, 1, n), "b": rng.normal(0, 3, n), "const": np.ones(n)}
    )


def test_scaler_statistics_come_from_train_only():
    train, test = _frame(0), _frame(1, shift=50)  # test is very different
    pre = Preprocessor().fit(train)
    assert np.allclose(pre.scaler_.mean_, train[["a", "b"]].mean().to_numpy())
    full_mean = pd.concat([train, test])["a"].mean()
    assert abs(pre.scaler_.mean_[0] - full_mean) > 10  # not fitted on test
    # test data is transformed with TRAIN stats, so it is not re-centred
    assert pre.transform(test)[:, 0].mean() > 30
    assert abs(pre.transform(train)[:, 0].mean()) < 1e-9


def test_imputation_uses_train_median():
    train = _frame(0)
    test = _frame(1, shift=50)
    test.loc[0, "a"] = np.nan
    pre = Preprocessor().fit(train)
    out = pre.transform(test)
    expected = (train["a"].median() - pre.scaler_.mean_[0]) / pre.scaler_.scale_[0]
    assert np.isclose(out[0, 0], expected)


def test_constant_columns_dropped():
    pre = Preprocessor().fit(_frame())
    assert pre.dropped_constant_ == ["const"]
    assert pre.feature_names_ == ["a", "b"]


def test_correlation_pruning_fit_on_train():
    rng = np.random.default_rng(0)
    a = rng.normal(size=300)
    train = pd.DataFrame({"a": a, "a_copy": a * 2 + 1, "b": rng.normal(size=300)})
    pre = Preprocessor(corr_threshold=0.95).fit(train)
    assert pre.dropped_correlated_ == ["a_copy"]
    assert pre.transform(train).shape[1] == 2


def test_column_mismatch_raises_with_names():
    pre = Preprocessor().fit(_frame())
    try:
        pre.transform(_frame().drop(columns=["b"]))
    except ValueError as e:
        assert "b" in str(e)
    else:
        raise AssertionError("expected ValueError")


def test_transform_before_fit_raises():
    try:
        Preprocessor().transform(_frame())
    except RuntimeError:
        return
    raise AssertionError("expected RuntimeError")


def test_save_load_roundtrip():
    train = _frame()
    pre = Preprocessor().fit(train)
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "p.joblib")
        pre.save(p)
        again = Preprocessor.load(p)
    assert np.allclose(pre.transform(train), again.transform(train))


def test_column_order_does_not_matter():
    train = _frame()
    pre = Preprocessor().fit(train)
    assert np.allclose(pre.transform(train), pre.transform(train[["const", "b", "a"]]))
