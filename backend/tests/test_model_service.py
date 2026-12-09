import json
import shutil
from pathlib import Path

import numpy as np
import pandas as pd

from backend.app.model_service import ModelService
from backend.tests.helpers import BUNDLE, ROOT, benign_record, malware_like_record, ref_features, tmpdir

DICT = str(ROOT / "backend" / "app" / "data" / "feature_dictionary.json")


def _svc(bundle=BUNDLE):
    return ModelService(str(bundle), DICT)


def test_bundle_loads_and_exposes_public_info():
    m = _svc()
    info = m.info()
    assert m.available and info["version"] and len(info["input_contract"]["columns"]) == 55
    assert info["known_limitations"] and "not antivirus" in info["advisory"].lower()
    assert "internal_evaluation" not in json.dumps(info)  # internal numbers never leave the backend


def test_matches_reference_scorer_numerically():
    from ml.bundle import LinearScorer  # oracle: allowed in tests only

    m, ref = _svc(), LinearScorer.load(BUNDLE)
    rng = np.random.default_rng(0)
    f = ref_features()
    for _ in range(25):
        rec = {c: float(rng.uniform(f[c]["min"], f[c]["max"])) for c in m.cols}
        got = m.score_one(rec)
        want = float(ref.logit(pd.DataFrame([rec]))[0])
        assert abs(got.logit - want) < 1e-9
        assert got.verdict_label == ref.verdict(np.array([want]))[0]


def test_verdicts_follow_thresholds():
    m = _svc()
    assert m.score_one(benign_record()).verdict_key == "low"
    hi = m.score_one(malware_like_record())
    assert hi.verdict_key == "malware_like" and hi.verdict_label == "Malware-like profile"
    assert m._verdict(m.t_review)[0] == "review" and m._verdict(m.t_high)[0] == "malware_like"
    assert m._verdict(m.t_review - 1e-6)[0] == "low"


def test_explanation_contributions_are_exact_and_described():
    m = _svc()
    s = m.score_one(malware_like_record())
    up = s.explanation["raises_score"]
    assert len(up) == 5 and all(u["contribution"] > 0 and u["label"] and u["description"] for u in up)
    assert all(u["direction"] in ("higher", "lower") for u in up) and s.explanation["summary"]
    for u in up:  # direction must agree with the numbers shown next to it
        assert (u["value"] > u["benign_typical"]) == (u["direction"] == "higher")
    assert [u["contribution"] for u in up] == sorted((u["contribution"] for u in up), reverse=True)
    rec = malware_like_record()
    x = np.array([rec[c] for c in m.cols])
    total = float((((x[m.idx] - m.mean) / m.scale) * m.coef).sum() + m.intercept)
    assert abs(total - s.logit) < 1e-9


def test_out_of_range_flags_features_outside_training_range():
    m = _svc()
    rec = benign_record()
    assert m.score_one(rec).out_of_range == []
    f = ref_features()
    rec[m.cols[0]] = f[m.cols[0]]["max"] + 1000
    rec[m.cols[1]] = f[m.cols[1]]["min"] - 1000
    assert set(m.score_one(rec).out_of_range) == {m.cols[0], m.cols[1]}


def test_tampered_bundle_makes_service_unavailable_without_leaking_detail():
    with tmpdir() as d:
        shutil.copytree(BUNDLE, Path(d) / "b")
        p = Path(d) / "b" / "model.json"
        m = json.loads(p.read_text())
        m["intercept"] += 0.5
        p.write_text(json.dumps(m))
        svc = _svc(Path(d) / "b")
        assert not svc.available and svc.reason == "BundleError" and str(d) not in svc.reason


def test_missing_bundle_and_bad_dictionary_unavailable():
    with tmpdir() as d:
        assert not _svc(Path(d) / "nope").available
        bad = Path(d) / "dict.json"
        bad.write_text(json.dumps({"features": {}}))
        assert not ModelService(str(BUNDLE), str(bad)).available


def test_score_matrix_matches_score_one():
    m = _svc()
    rec = malware_like_record()
    X = np.array([[rec[c] for c in m.cols]])
    assert abs(m.score_matrix(X)[0] - m.score_one(rec).logit) < 1e-9


def test_info_when_unavailable_reveals_nothing_else():
    with tmpdir() as d:
        info = _svc(Path(d) / "nope").info()
        assert set(info) == {"available", "advisory"} and info["available"] is False


def test_low_verdict_lists_no_reasons_for_suspicion_but_explains_why_it_looks_benign():
    m = _svc()
    s = m.score_one(benign_record())
    assert s.verdict_key == "low" and s.explanation["raises_score"] == []
    assert s.explanation["lowers_score"] and "Nothing pushed" in s.explanation["summary"]
    assert all(e["contribution"] < 0 for e in s.explanation["lowers_score"])


def test_review_verdict_explains_what_raised_the_score():
    m = _svc()
    lo, hi = m.t_review, m.t_high
    rec = malware_like_record()
    # walk from the benign record toward the extreme one until the score lands in the review band
    base = benign_record()
    for t in np.linspace(0, 1, 2001):
        mix = {c: base[c] + t * (rec[c] - base[c]) for c in m.cols}
        s = m.score_one(mix)
        if s.verdict_key == "review":
            assert s.explanation["raises_score"] and lo <= s.logit < hi
            return
    raise AssertionError("no point on the path fell inside the review band")


def test_feature_catalog_covers_all_inputs_in_order_with_ranges():
    m = _svc()
    cat = m.feature_catalog()
    assert [f["name"] for f in cat["features"]] == m.cols and len(cat["features"]) == 55
    assert cat["groups"][0] == "Processes" and len(cat["groups"]) == len(set(cat["groups"]))
    assert {f["group"] for f in cat["features"]} == set(cat["groups"])
    for f in cat["features"]:
        assert f["label"] and f["description"] and f["min"] <= f["typical"] <= f["max"], f["name"]
