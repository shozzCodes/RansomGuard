import numpy as np

from ml.evaluate import confusion, evaluate, metrics_from_confusion, select_threshold


def test_metrics_match_hand_computation():
    y = np.array([1, 1, 1, 0, 0, 0, 0, 0])
    pred = np.array([1, 1, 0, 1, 0, 0, 0, 0])  # tp=2 fn=1 fp=1 tn=4
    c = confusion(y, pred)
    assert c == {"tn": 4, "fp": 1, "fn": 1, "tp": 2}
    m = metrics_from_confusion(c)
    assert np.isclose(m["accuracy"], 6 / 8)
    assert np.isclose(m["precision"], 2 / 3)
    assert np.isclose(m["recall"], 2 / 3)
    assert np.isclose(m["f1"], 2 / 3)
    assert np.isclose(m["fpr"], 1 / 5)


def test_no_positive_predictions_is_zero_not_error():
    m = metrics_from_confusion({"tn": 5, "fp": 0, "fn": 3, "tp": 0})
    assert m["precision"] == 0.0 and m["recall"] == 0.0 and m["f1"] == 0.0 and m["fpr"] == 0.0


def test_prediction_is_score_at_or_above_threshold():
    r = evaluate(np.array([0, 1]), np.array([0.5, 0.5]), 0.5)
    assert r["confusion"]["tp"] == 1 and r["confusion"]["fp"] == 1


def test_threshold_respects_fpr_target_and_maximises_recall():
    rng = np.random.default_rng(0)
    y = np.r_[np.zeros(1000), np.ones(300)].astype(int)
    s = np.r_[rng.normal(0, 1, 1000), rng.normal(2.5, 1, 300)]
    t = select_threshold(y, s, target_fpr=0.01)
    r = evaluate(y, s, t)
    assert r["fpr"] <= 0.01
    # any lower threshold that also respects the target cannot have higher recall
    for lower in np.linspace(t - 1, t, 50):
        e = evaluate(y, s, lower)
        if e["fpr"] <= 0.01:
            assert e["recall"] <= r["recall"] + 1e-12


def test_threshold_is_feasible_when_classes_overlap_completely():
    y = np.array([0, 0, 0, 0, 1, 1])
    s = np.array([0.9, 0.8, 0.7, 0.6, 0.1, 0.2])  # positives score LOWER than negatives
    t = select_threshold(y, s, target_fpr=0.0)
    assert evaluate(y, s, t)["fpr"] == 0.0
