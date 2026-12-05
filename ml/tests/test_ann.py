import os
import tempfile

import numpy as np

from ml.ann import NumpyMLP


def _net(d=5, seed=0, dropout=0.0):
    net = NumpyMLP(hidden=(7, 5, 3), dropout=dropout, seed=seed)
    net._init(d, np.random.default_rng(seed))
    return net


def test_gradients_match_numerical_gradients():
    rng = np.random.default_rng(1)
    X, y = rng.normal(size=(12, 5)), (rng.random(12) > 0.5).astype(float)
    w = rng.uniform(0.5, 2, 12)
    net = _net()
    _, gW, gb = net._loss_and_grads(X, y, w)
    h = 1e-6
    for params, grads in ((net.W, gW), (net.b, gb)):
        for k in range(len(params)):
            for _ in range(6):  # spot-check random entries of every tensor
                idx = tuple(rng.integers(0, s) for s in params[k].shape)
                old = params[k][idx]
                params[k][idx] = old + h
                up, _, _ = net._loss_and_grads(X, y, w)
                params[k][idx] = old - h
                dn, _, _ = net._loss_and_grads(X, y, w)
                params[k][idx] = old
                num = (up - dn) / (2 * h)
                ana = grads[k][idx]
                assert abs(num - ana) < 1e-6 + 1e-4 * abs(num), (k, idx, num, ana)


def test_learns_nonlinear_problem():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(1500, 2))
    y = ((X[:, 0] * X[:, 1]) > 0).astype(int)  # XOR-like: a linear model cannot do this
    net = NumpyMLP(hidden=(16, 16, 8), dropout=0.0, lr=0.01, max_epochs=150, patience=20, seed=0)
    net.fit(X[:1000], y[:1000], X[1000:1250], y[1000:1250])
    acc = ((net.predict_proba(X[1250:])[:, 1] >= 0.5) == y[1250:]).mean()
    assert acc > 0.9


def test_deterministic_for_same_seed_and_different_for_other_seed():
    rng = np.random.default_rng(0)
    X, y = rng.normal(size=(300, 4)), (rng.random(300) > 0.7).astype(int)
    a = NumpyMLP(hidden=(8, 4, 2), max_epochs=3, seed=3).fit(X, y).predict_proba(X)
    b = NumpyMLP(hidden=(8, 4, 2), max_epochs=3, seed=3).fit(X, y).predict_proba(X)
    c = NumpyMLP(hidden=(8, 4, 2), max_epochs=3, seed=4).fit(X, y).predict_proba(X)
    assert np.array_equal(a, b) and not np.allclose(a, c)


def test_early_stopping_restores_best_weights_and_stops():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(400, 3))
    y = (X[:, 0] > 0).astype(int)
    net = NumpyMLP(hidden=(32, 16, 8), lr=0.01, max_epochs=100, patience=3, seed=0)
    net.fit(X[:200], y[:200], X[200:], y[200:])
    assert len(net.history["val_loss"]) < 100
    best = min(net.history["val_loss"])
    p = np.clip(net.predict_proba(X[200:])[:, 1], 1e-12, 1 - 1e-12)
    now = float(np.mean(-(y[200:] * np.log(p) + (1 - y[200:]) * np.log(1 - p))))
    assert abs(now - best) < 1e-9  # weights restored to the best epoch


def test_save_load_roundtrip_without_pickle():
    rng = np.random.default_rng(0)
    X, y = rng.normal(size=(200, 4)), (rng.random(200) > 0.5).astype(int)
    net = NumpyMLP(hidden=(8, 4, 2), max_epochs=2).fit(X, y)
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "m.npz")
        net.save(p)
        again = NumpyMLP.load(p)
    assert np.allclose(net.predict_proba(X), again.predict_proba(X))


def test_class_weights_balance_minority_class():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(1000, 3))
    y = (X[:, 0] + rng.normal(0, 1, 1000) > 1.6).astype(int)  # rare positives, noisy
    w = NumpyMLP(hidden=(8, 4, 2), max_epochs=30, class_weight="balanced").fit(X, y)
    u = NumpyMLP(hidden=(8, 4, 2), max_epochs=30, class_weight=None).fit(X, y)
    assert w.predict_proba(X)[:, 1].mean() > u.predict_proba(X)[:, 1].mean()
