import os
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from ml.data import load_task
from ml.tests.helpers import make_csv_frame, make_task

REAL = Path(__file__).resolve().parents[2] / "data" / "raw" / "malmem.csv"


def test_label_comes_from_category_and_other_types_excluded():
    t = make_task()
    assert set(t.meta["type"]) == {"Benign", "Ransomware"}  # spyware excluded
    assert int(t.y.sum()) == 24 * 10
    assert (t.y == (t.meta["type"] == "Ransomware")).all()


def test_benign_rows_are_their_own_groups():
    t = make_task()
    b = t.meta[t.meta["type"] == "Benign"]
    assert b["group"].nunique() == len(b)


def test_malware_grouped_by_executable():
    t = make_task()
    r = t.meta[t.meta["type"] == "Ransomware"]
    assert r["group"].nunique() == 24
    assert (r.groupby("group").size() == 10).all()


def test_exact_duplicates_removed():
    df = make_csv_frame()
    df = pd.concat([df, df.iloc[[0, 1]]], ignore_index=True)  # two exact duplicates
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "x.csv")
        df.to_csv(p, index=False)
        t = load_task(p)
    assert t.report["duplicates_removed_by_type"] == {"Ransomware": 2}


def test_missing_required_columns_raises():
    df = make_csv_frame().drop(columns=["Class"])
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "x.csv")
        df.to_csv(p, index=False)
        try:
            load_task(p)
        except ValueError as e:
            assert "Class" in str(e)
        else:
            raise AssertionError("expected ValueError")


def test_real_dataset_task_counts():
    if not REAL.exists():
        raise unittest.SkipTest("real dataset not present")
    t = load_task(REAL)
    # Verified in Phase 1 for this file: 29,227 benign, 9,529 ransomware minus 6 duplicates.
    assert (int(t.y.sum()), int((1 - t.y).sum())) == (9523, 29227)
    assert t.report["executables_spanning_multiple_families"] == 0
