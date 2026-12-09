"""Cross-platform replacement for the Makefile (works on Windows PowerShell, macOS, Linux).

Usage:  python tasks.py <task> [--dry-run]
Backend/ML: setup lint format test prepare train bundle api
Frontend:   web-install web web-check web-test web-build web-e2e   (need Node.js 20+)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

PY = sys.executable
NPM = shutil.which("npm") or "npm"  # resolves npm.cmd on Windows
WEB = str(Path(__file__).resolve().parent / "frontend")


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
    "web-install": [(([NPM, "install"]), WEB)],
    "web": [(([NPM, "run", "dev"]), WEB)],
    "web-check": [([NPM, "run", "typecheck"], WEB), ([NPM, "run", "lint"], WEB), ([NPM, "test"], WEB)],
    "web-test": [([NPM, "test"], WEB)],
    "web-build": [([NPM, "run", "build"], WEB)],
    "web-e2e": [([NPM, "run", "e2e"], WEB)],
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
        cwd = None
        if isinstance(step, tuple):  # (command, working directory)
            step, cwd = step
        print("->", " ".join(step), f"(in {cwd})" if cwd else "")
        if not dry and (rc := subprocess.call(step, env=env, cwd=cwd)):
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
