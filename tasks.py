"""Cross-platform replacement for the Makefile (works on Windows PowerShell, macOS, Linux).

Usage:  python tasks.py <task> [--dry-run]
Tasks:  setup lint format test prepare train bundle api
"""

from __future__ import annotations

import os
import subprocess
import sys

PY = sys.executable


def pytest_allow_empty() -> int:
    rc = subprocess.call([PY, "-m", "pytest"])
    return 0 if rc == 5 else rc  # exit code 5 = "no tests collected", fine in early phases


TASKS: dict[str, list] = {
    "setup": [[PY, "-m", "pip", "install", "-r", "requirements-dev.txt"]],
    "lint": [[PY, "-m", "ruff", "check", "ml", "backend"], [PY, "-m", "black", "--check", "ml", "backend"]],
    "format": [[PY, "-m", "ruff", "check", "--fix", "ml", "backend"], [PY, "-m", "black", "ml", "backend"]],
    "test": [pytest_allow_empty],
    "prepare": [[PY, "-m", "ml.prepare", "--seed", "0"]],
    "train": [[PY, "-m", "ml.train"], [PY, "-m", "ml.aggregate"]],
    "bundle": [[PY, "-m", "ml.holdout"], [PY, "-m", "ml.select_model"], [PY, "-m", "ml.export"]],
    "api": [[PY, "-m", "uvicorn", "backend.app.main:create_app", "--factory", "--reload", "--port", "8000"]],
}


def main(argv: list[str]) -> int:
    dry = "--dry-run" in argv
    args = [a for a in argv if not a.startswith("--")]
    if len(args) != 1 or args[0] not in TASKS:
        print(__doc__)
        return 2
    env = dict(os.environ)
    if args[0] == "api":
        env.setdefault("RG_COOKIE_SECURE", "0")  # plain-http local development only
    for step in TASKS[args[0]]:
        if callable(step):
            print("->", step.__name__)
            if not dry and (rc := step()):
                return rc
            continue
        print("->", " ".join(step))
        if not dry and (rc := subprocess.call(step, env=env)):
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
