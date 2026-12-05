"""Apply the pre-declared selection rule (config: gate + selection). Internal.

1) must pass the family hold-out gate
2) rank by mean VALIDATION average precision (primary protocol, all seeds)
3) candidates within ap_tie_margin of the best are ties -> most interpretable wins
The test set plays no part in the choice.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from ml.config import load_config


def select(cfg: dict, runs_dir="artifacts/runs", holdout="artifacts/holdout_summary.json") -> dict:
    gate = json.loads(Path(holdout).read_text())["models"]
    ap: dict[str, float] = {}
    for name in gate:
        runs = [json.loads(f.read_text()) for f in Path(runs_dir).glob(f"{name}_seed*.json")]
        ap[name] = float(np.mean([max(g["val_average_precision"] for g in r["grid_tried"])
                                  for r in runs]))
    passed = [n for n in gate if gate[n]["passed"]]
    if not passed:
        raise RuntimeError("no model passed the family hold-out gate; nothing may be shipped")
    best = max(ap[n] for n in passed)
    margin = cfg["selection"]["ap_tie_margin"]
    tied = [n for n in passed if best - ap[n] <= margin]
    order = cfg["selection"]["simplicity_order"]
    chosen = min(tied, key=order.index)
    return {
        "rule": "gate -> mean validation AP -> ties within margin broken by interpretability",
        "mean_validation_ap": {n: round(v, 5) for n, v in ap.items()},
        "passed_gate": passed, "tied_candidates": tied, "ap_tie_margin": margin,
        "simplicity_order": order, "chosen": chosen,
    }


if __name__ == "__main__":
    r = select(load_config())
    Path("artifacts/selection.json").write_text(json.dumps(r, indent=2))
    print(json.dumps(r, indent=2))
