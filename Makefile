PY ?= python

.PHONY: help setup lint format test test-py test-web prepare train bundle api web

help:
	@echo "make setup | lint | format | test | train | api | web"

setup:
	$(PY) -m pip install -r requirements-dev.txt
	pre-commit install

lint:
	ruff check ml backend
	black --check ml backend

format:
	ruff check --fix ml backend
	black ml backend

test: test-py test-web

# pytest exits with code 5 when it collects zero tests; that is fine in early phases.
test-py:
	@$(PY) -m pytest; rc=$$?; if [ $$rc -eq 5 ]; then echo "(no tests collected yet)"; exit 0; else exit $$rc; fi

test-web:
	@if [ -f frontend/package.json ]; then cd frontend && npm test --if-present; else echo "(frontend not created yet - Phase 6)"; fi

prepare:
	$(PY) -m ml.prepare --seed 0

train:
	$(PY) -m ml.train && $(PY) -m ml.aggregate

bundle:
	$(PY) -m ml.holdout && $(PY) -m ml.select_model && $(PY) -m ml.export

api:
	RG_COOKIE_SECURE=0 $(PY) -m uvicorn backend.app.main:create_app --factory --reload --port 8000

web:
	@echo "Frontend arrives in Phase 6."
