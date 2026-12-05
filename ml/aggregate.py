"""Aggregate per-seed run files into artifacts/metrics.json.

INTERNAL: never shown in the product.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

METRICS = ["accuracy", "precision", "recall", "f1", "fpr", "roc_auc", "pr_auc"]
MODES = ["test_tuned", "test_default"]


def _summ(vals: list[float]) -> dict:
    a = np.array(vals, dtype=float)
    return {
        "mean": round(float(a.mean()), 6),
        "std": round(float(a.std(ddof=1)), 6) if len(a) > 1 else 0.0,
        "per_seed": [round(float(v), 6) for v in a],
    }


def aggregate(runs_dir: str | Path = "artifacts/runs", out: str | Path | None = None) -> dict:
    runs = [json.loads(f.read_text()) for f in sorted(Path(runs_dir).glob("*_seed*.json"))]
    if not runs:
        raise FileNotFoundError(f"no run files in {runs_dir}")
    models: dict[str, dict] = {}
    for name in sorted({r["model"] for r in runs}):
        rs = sorted((r for r in runs if r["model"] == name), key=lambda r: r["seed"])
        entry: dict = {
            "display_name": rs[0]["display_name"],
            "seeds": [r["seed"] for r in rs],
            "best_params_per_seed": [r["best_params"] for r in rs],
        }
        for mode in MODES:
            entry[mode] = {m: _summ([r[mode][m] for r in rs]) for m in METRICS}
            entry[mode]["confusion_mean"] = {
                k: round(float(np.mean([r[mode]["confusion"][k] for r in rs])), 2)
                for k in ("tn", "fp", "fn", "tp")
            }
        models[name] = entry
    first = runs[0]
    result = {
        "schema": 1,
        "internal_only": True,
        "status": "baselines_only",
        "threshold_rule": first["threshold_rule"],
        "threshold_chosen_on": "validation",
        "reporting": "test set, mean/std over seeds; seed changes the grouped split as well",
        "n_features": first["n_features"],
        "models": models,
    }
    if out:
        Path(out).write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    r = aggregate(out="artifacts/metrics.json")
    for n, e in r["models"].items():
        t = e["test_tuned"]
        rec, fpr = t["recall"], t["fpr"]
        print(
            f"{e['display_name']:20s} recall {rec['mean']:.4f}±{rec['std']:.4f}  "
            f"fpr {fpr['mean']:.4f}±{fpr['std']:.4f}  f1 {t['f1']['mean']:.4f}  "
            f"pr_auc {t['pr_auc']['mean']:.4f}"
        )
