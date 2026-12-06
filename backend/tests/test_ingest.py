from backend.app.errors import ApiError
from backend.app.ingest import validate_single
from backend.tests.helpers import benign_record

COLS = list(benign_record())


def _err(payload):
    try:
        validate_single(payload, COLS)
    except ApiError as e:
        return e
    raise AssertionError("accepted invalid input")


def test_valid_record_roundtrips_and_ints_become_floats():
    rec = benign_record()
    rec[COLS[0]] = 3  # int
    r = validate_single({"features": rec, "sample_id": "host-01:run.3"}, COLS)
    assert r.sample_id == "host-01:run.3" and r.features[COLS[0]] == 3.0 and r.notices == []


def test_missing_and_unexpected_columns_are_listed():
    rec = benign_record()
    del rec[COLS[0]]
    rec["evil"] = 1
    e = _err({"features": rec})
    assert e.code == "invalid_columns" and e.details["missing"] == [COLS[0]]
    assert e.details["unexpected"] == ["evil"] and e.details["missing_count"] == 1


def test_category_and_class_ignored_with_notice():
    rec = benign_record() | {"Category": "Benign", "Class": "Benign"}
    r = validate_single({"features": rec}, COLS)
    assert len(r.notices) == 2 and "Category" not in r.features


def test_bad_values_rejected():
    import math
    for bad in (True, "5", None, float("nan"), math.inf, -math.inf, 1e13, [1], {"a": 1}):
        rec = benign_record()
        rec[COLS[1]] = bad
        e = _err({"features": rec})
        assert e.code == "invalid_value" and e.details["fields"] == [COLS[1]], bad


def test_structure_errors():
    assert _err("nope").code == "invalid_request"
    assert _err({"nofeatures": 1}).code == "invalid_request"
    assert _err({"features": [1, 2]}).code == "invalid_request"
    assert _err({"features": benign_record(), "extra": 1}).code == "invalid_request"
    big = {f"k{i}": 1 for i in range(500)}
    assert _err({"features": big}).code == "invalid_columns"


def test_sample_id_validation():
    for bad in ("", "a" * 65, "has space", "<b>", "x;y", 5, ["a"]):
        assert _err({"features": benign_record(), "sample_id": bad}).code == "invalid_sample_id", bad
    assert validate_single({"features": benign_record(), "sample_id": None}, COLS).sample_id is None


def test_error_lists_are_capped():
    rec = {f"junk{i}": 1 for i in range(100)}
    e = _err({"features": rec})
    assert len(e.details["unexpected"]) == 20 and e.details["unexpected_count"] == 100
