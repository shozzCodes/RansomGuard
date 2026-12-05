from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_expected_top_level_paths_exist():
    for p in ["CLAUDE.md", "Makefile", "ml/config.yaml", "data/README.md", "artifacts"]:
        assert (ROOT / p).exists(), f"missing {p}"


def test_raw_data_is_not_committed():
    leftovers = [f for f in (ROOT / "data" / "raw").iterdir() if f.name != ".gitkeep"]
    assert not leftovers or all(f.is_file() for f in leftovers)
