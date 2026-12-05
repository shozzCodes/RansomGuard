"""Load and validate ml/config.yaml."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

DEFAULT_PATH = Path(__file__).with_name("config.yaml")


def load_config(path: str | Path = DEFAULT_PATH) -> dict[str, Any]:
    cfg = yaml.safe_load(Path(path).read_text())
    s = cfg["split"]
    total = s["train"] + s["val"] + s["test"]
    if abs(total - 1.0) > 1e-9:
        raise ValueError(f"split ratios must sum to 1, got {total}")
    if cfg["grouping"]["benign"] != "row":
        raise ValueError("only benign grouping 'row' is implemented (user decision, Phase 1)")
    if cfg["grouping"]["shared_executable_policy"] != "keep_together":
        raise ValueError("only shared_executable_policy 'keep_together' is implemented")
    return cfg
