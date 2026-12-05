import unittest
from pathlib import Path

import numpy as np

from ml.config import load_config
from ml.prepare import build
from ml.split import (
    Split,
    assert_valid_split,
    family_holdout_split,
    grouped_stratified_split,
)
from ml.tests.helpers import make_task

REAL = Path(__file__).resolve().parents[2] / "data" / "raw" / "malmem.csv"


def _split(task, seed=0):
    return grouped_stratified_split(task.y, task.meta["group"], (0.7, 0.15, 0.15), seed)


def test_no_group_overlap_and_complete():
    t = make_task()
    s = _split(t)
    assert_valid_split(s, t.meta["group"], len(t.y))


def test_ratios_close_to_target():
    t = make_task(n_benign=2000)
    s = _split(t)
    n = len(t.y)
    for name, target in (("train", .7), ("val", .15), ("test", .15)):
        assert abs(len(s[name]) / n - target) < 0.03, name


def test_stratified_class_balance():
    t = make_task(n_benign=2000)
    s = _split(t)
    overall = t.y.mean()
    for name in ("train", "val", "test"):
        assert abs(t.y.to_numpy()[s[name]].mean() - overall) < 0.05, name


def test_deterministic_per_seed_and_varies_across_seeds():
    t = make_task()
    a, b, c = _split(t, 1), _split(t, 1), _split(t, 2)
    assert np.array_equal(a.test, b.test)
    assert not np.array_equal(a.test, c.test)


def test_validator_catches_group_leak():
    t = make_task()
    s = _split(t)
    # move one ransomware row of a test executable into train -> same executable in two subsets
    r = np.flatnonzero((t.meta["type"] == "Ransomware").to_numpy())
    victim = next(i for i in s.test if i in set(r.tolist()))
    leaked = Split(np.append(s.train, victim), s.val, s.test[s.test != victim])
    try:
        assert_valid_split(leaked, t.meta["group"], len(t.y))
    except AssertionError as e:
        assert "shared" in str(e)
    else:
        raise AssertionError("leak not detected")


def test_mixed_label_group_raises():
    try:
        grouped_stratified_split([0, 1], ["g", "g"])
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_family_holdout_excludes_family_from_train_val():
    t = make_task()
    s = _split(t)
    h, info = family_holdout_split(t.meta, s, "Conti")
    fam = t.meta["family"].to_numpy()
    assert not (fam[h.train] == "Conti").any() and not (fam[h.val] == "Conti").any()
    assert (fam[h.test] == "Conti").sum() == 120
    assert info["holdout_rows"] == 120
    # test = Conti + benign only
    assert set(t.meta["type"].to_numpy()[h.test]) <= {"Benign", "Ransomware"}
    assert set(fam[h.test][t.meta["type"].to_numpy()[h.test] == "Ransomware"]) == {"Conti"}


def test_family_holdout_keeps_shared_executable_out_of_train():
    t = make_task(shared_exe=True)  # one executable id appears under Ako and Conti
    s = _split(t)
    h, info = family_holdout_split(t.meta, s, "Conti")
    exe = t.meta["exe_id"].to_numpy()
    hold_exes = set(exe[t.meta["family"].to_numpy() == "Conti"].tolist())
    assert not (set(exe[h.train].tolist()) & hold_exes)
    assert not (set(exe[h.val].tolist()) & hold_exes)
    assert info["removed_from_train_val_shared_exe"] > 0


def test_build_reports_overlap_passed_and_fits_on_train_only():
    t = make_task(n_benign=1000)
    p = build(t, load_config(), seed=0)
    assert p.report["group_overlap_check"] == "passed"
    assert p.report["preprocessing"]["fitted_on_rows"] == len(p.split.train)


def test_real_data_primary_and_holdout_splits():
    if not REAL.exists():
        raise unittest.SkipTest("real dataset not present")
    from ml.data import load_task

    cfg = load_config()
    task = load_task(REAL)
    p = build(task, cfg, seed=0)
    assert_valid_split(p.split, task.meta["group"], len(task.y))
    assert abs(p.report["subsets"]["train"]["fraction_of_rows"] - 0.70) < 0.01
    for fam in ("Ako", "Conti", "Maze", "Pysa", "Shade"):
        h = build(task, cfg, seed=0, holdout_family=fam)
        assert h.report["group_overlap_check"] == "passed"
        assert h.report["subsets"]["train"]["ransomware"] > 0
