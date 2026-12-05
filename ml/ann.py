"""Feed-forward ANN from the paper (Table 3) in plain NumPy.

51 -> Dense128 ReLU -> Dropout -> Dense64 ReLU -> Dropout -> Dense32 ReLU -> Dense1 sigmoid.
Class-weighted binary cross-entropy, Adam, mini-batches, early stopping on validation loss with
best-weights restore. NumPy (not TensorFlow) so training is reproducible in any environment and
the product can serve the model without a deep-learning runtime. Backprop is gradient-checked
in tests.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -60, 60)))


class NumpyMLP:
    def __init__(
        self,
        hidden: tuple[int, ...] = (128, 64, 32),
        dropout: float = 0.3,
        lr: float = 0.001,
        batch_size: int = 256,
        max_epochs: int = 100,
        patience: int = 10,
        class_weight: str | None = "balanced",
        seed: int = 0,
    ) -> None:
        self.hidden, self.dropout, self.lr = tuple(hidden), dropout, lr
        self.batch_size, self.max_epochs, self.patience = batch_size, max_epochs, patience
        self.class_weight, self.seed = class_weight, seed
        self.W: list[np.ndarray] = []
        self.b: list[np.ndarray] = []
        self.history: dict[str, list[float]] = {"train_loss": [], "val_loss": []}
        self.best_epoch_: int | None = None

    # ---- parameters -------------------------------------------------------------------------
    def _init(self, d: int, rng: np.random.Generator) -> None:
        sizes = [d, *self.hidden, 1]
        self.W, self.b = [], []
        for i, o in zip(sizes[:-1], sizes[1:], strict=True):
            lim = np.sqrt(6.0 / (i + o))  # Glorot uniform (Keras default)
            self.W.append(rng.uniform(-lim, lim, (i, o)))
            self.b.append(np.zeros(o))

    # ---- forward / backward -----------------------------------------------------------------
    def _forward(self, X, rng=None):
        """Dropout follows the first two hidden layers (as in Table 3) when rng is given."""
        acts, masks, a = [X], [], X
        n_hidden = len(self.W) - 1
        for k in range(n_hidden):
            a = np.maximum(a @ self.W[k] + self.b[k], 0.0)
            mask = None
            if rng is not None and self.dropout > 0 and k < 2:
                mask = (rng.random(a.shape) >= self.dropout) / (1.0 - self.dropout)
                a = a * mask
            masks.append(mask)
            acts.append(a)
        z = a @ self.W[-1] + self.b[-1]
        return acts, masks, z[:, 0]

    def _loss_and_grads(self, X, y, w, rng=None):
        B = len(y)
        acts, masks, z = self._forward(X, rng)
        p = _sigmoid(z)
        eps = 1e-12
        loss = float(np.mean(w * -(y * np.log(p + eps) + (1 - y) * np.log(1 - p + eps))))
        delta = (w * (p - y) / B)[:, None]  # dLoss/dz for the output unit
        gW, gb = [None] * len(self.W), [None] * len(self.W)
        for k in range(len(self.W) - 1, -1, -1):
            gW[k] = acts[k].T @ delta
            gb[k] = delta.sum(0)
            if k > 0:
                back = delta @ self.W[k].T
                if masks[k - 1] is not None:
                    back = back * masks[k - 1]
                delta = back * (acts[k] > 0)
        return loss, gW, gb

    # ---- training ---------------------------------------------------------------------------
    def fit(self, X, y, X_val=None, y_val=None) -> NumpyMLP:
        X, y = np.asarray(X, float), np.asarray(y, float)
        rng = np.random.default_rng(self.seed)
        self._init(X.shape[1], rng)
        if self.class_weight == "balanced":
            n1 = max(y.sum(), 1.0)
            cw = {0: len(y) / (2 * max(len(y) - n1, 1.0)), 1: len(y) / (2 * n1)}
        else:
            cw = {0: 1.0, 1: 1.0}
        sw = np.where(y == 1, cw[1], cw[0])

        params = self.W + self.b
        m = [np.zeros_like(p) for p in params]
        v = [np.zeros_like(p) for p in params]
        t, b1, b2, eps = 0, 0.9, 0.999, 1e-7
        best, best_w, bad = np.inf, None, 0
        self.history = {"train_loss": [], "val_loss": []}
        for epoch in range(self.max_epochs):
            order = rng.permutation(len(y))
            ep_loss = 0.0
            for s in range(0, len(y), self.batch_size):
                idx = order[s : s + self.batch_size]
                loss, gW, gb = self._loss_and_grads(X[idx], y[idx], sw[idx], rng)
                ep_loss += loss * len(idx)
                t += 1
                for i, g in enumerate(gW + gb):
                    m[i] = b1 * m[i] + (1 - b1) * g
                    v[i] = b2 * v[i] + (1 - b2) * g * g
                    step = self.lr * np.sqrt(1 - b2**t) / (1 - b1**t)
                    params[i] -= step * m[i] / (np.sqrt(v[i]) + eps)
            self.history["train_loss"].append(ep_loss / len(y))
            if X_val is None:
                continue
            p = np.clip(self.predict_proba(X_val)[:, 1], 1e-12, 1 - 1e-12)
            yv = np.asarray(y_val, float)
            vloss = float(np.mean(-(yv * np.log(p) + (1 - yv) * np.log(1 - p))))
            self.history["val_loss"].append(vloss)
            if vloss < best - 1e-6:
                best, bad, self.best_epoch_ = vloss, 0, epoch
                best_w = ([w.copy() for w in self.W], [c.copy() for c in self.b])
            else:
                bad += 1
                if bad >= self.patience:
                    break
        if best_w is not None:
            self.W, self.b = best_w
        return self

    # ---- inference / persistence ------------------------------------------------------------
    def predict_proba(self, X) -> np.ndarray:
        _, _, z = self._forward(np.asarray(X, float))
        p = _sigmoid(z)
        return np.column_stack([1 - p, p])

    def save(self, path: str | Path) -> None:
        arrays = {f"W{i}": w for i, w in enumerate(self.W)}
        arrays |= {f"b{i}": c for i, c in enumerate(self.b)}
        np.savez(path, hidden=np.array(self.hidden), dropout=self.dropout, **arrays)

    @staticmethod
    def load(path: str | Path) -> NumpyMLP:
        z = np.load(path, allow_pickle=False)  # no pickle: safe to load
        net = NumpyMLP(hidden=tuple(int(h) for h in z["hidden"]), dropout=float(z["dropout"]))
        n = len(net.hidden) + 1
        net.W = [z[f"W{i}"] for i in range(n)]
        net.b = [z[f"b{i}"] for i in range(n)]
        return net
