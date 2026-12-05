import json
import os
import tempfile

from ml.aggregate import aggregate
from ml.config import load_config
from ml.tests.helpers import make_task
from ml.train import run_baseline


def _cfg():
    cfg = load_config()
    cfg["baselines"]["grids"] = {
        "logistic_regression": {"C": [0.1, 1]},
        "decision_tree": {"max_depth": [3, None]},
        "random_forest": {"max_depth": [None]},
        "svm": {"C": [1]},
    }
    cfg["baselines"]["fixed"] = {"random_forest": {"n_estimators": 20}}
    return cfg


def test_run_baseline_structure_and_threshold_provenance():
    task = make_task(n_benign=800)
    res, _ = run_baseline(task, _cfg(), "logistic_regression", 0)
    assert res["threshold_chosen_on"] == "validation"
    # the same validation-chosen threshold is applied to the test set
    assert res["test_tuned"]["threshold"] == res["val_tuned"]["threshold"]
    assert res["val_tuned"]["fpr"] <= _cfg()["threshold"]["target_fpr"]
    assert {"confusion", "recall", "fpr", "roc_auc", "pr_auc"} <= set(res["test_tuned"])
    assert len(res["grid_tried"]) == 2 and "test" not in json.dumps(res["grid_tried"])


def test_all_baselines_run():
    task = make_task(n_benign=800)
    for name in ("logistic_regression", "decision_tree", "random_forest", "svm"):
        res, _ = run_baseline(task, _cfg(), name, 1)
        assert res["model"] == name and 0.0 <= res["test_tuned"]["recall"] <= 1.0


def test_aggregate_mean_std_over_seeds():
    task = make_task(n_benign=800)
    with tempfile.TemporaryDirectory() as d:
        for seed in (0, 1, 2):
            res, _ = run_baseline(task, _cfg(), "decision_tree", seed)
            open(os.path.join(d, f"decision_tree_seed{seed}.json"), "w").write(json.dumps(res))
        agg = aggregate(d)
    e = agg["models"]["decision_tree"]["test_tuned"]["recall"]
    assert len(e["per_seed"]) == 3
    assert agg["internal_only"] is True
