"""Synthetic data in the real schema, so tests do not need the CIC-MalMem CSV."""

from __future__ import annotations

import numpy as np
import pandas as pd

FEATS = [f"f{i}" for i in range(6)]


def make_csv_frame(n_exe_per_family=12, dumps=10, n_benign=400, seed=0, shared_exe=False):
    rng = np.random.default_rng(seed)
    rows = []
    fams = [("Ransomware", "Ako"), ("Ransomware", "Conti"), ("Spyware", "CWS")]
    for t, fam in fams:
        for e in range(n_exe_per_family):
            exe = f"{fam.lower()}{e:03d}abc"
            if shared_exe and fam == "Conti" and e == 0:
                exe = "ako000abc"  # same executable id seen under another family
            base = rng.normal(5 if t == "Ransomware" else 2, 1, len(FEATS))
            for r in range(dumps):
                noisy = base + rng.normal(0, 0.05, 6)
                rows.append([f"{t}-{fam}-{exe}-{r}.raw", "Malware", *noisy])
    for _ in range(n_benign):
        rows.append(["Benign", "Benign", *rng.normal(0, 1, len(FEATS))])
    return pd.DataFrame(rows, columns=["Category", "Class", *FEATS])


def make_task(**kw):
    from ml.data import load_task
    import tempfile, os

    df = make_csv_frame(**kw)
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "x.csv")
        df.to_csv(p, index=False)
        return load_task(p)
