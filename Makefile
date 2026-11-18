# Test harness shortcuts. Run from the repository root with the virtual environment active.

.PHONY: test test-fast cov

test:          ## every test, in parallel (about 30 s)
	pytest -n auto

test-fast:     ## skip model training and the full demo (about 15 s)
	pytest -n auto -m "not slow"

cov:           ## coverage report; fails under 85%, as CI does
	pytest -n auto --cov --cov-report=term --cov-report=html --cov-fail-under=85
	@echo "Open htmlcov/index.html for line-by-line coverage."
