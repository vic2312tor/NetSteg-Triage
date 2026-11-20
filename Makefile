# Test harness shortcuts. Run from the repository root with the virtual environment active.

.PHONY: test test-fast cov golden lint

test:          ## every test, in parallel (about 30 s)
	pytest -n auto

test-fast:     ## skip model training and the full demo (about 15 s)
	pytest -n auto -m "not slow"

cov:           ## coverage report; fails under 85% line coverage, as CI does (branch coverage is reported)
	pytest -n auto --cov --cov-report=term --cov-report=html --cov-report=json
	python tools/coverage_gate.py coverage.json --min-lines 85
	@echo "Open htmlcov/index.html for line-by-line coverage."

golden:        ## deliberately refresh the frozen scores in tests/golden, then review `git diff tests/golden`
	pytest -m golden --update-golden || [ $$? -eq 5 ]   # 5 = no golden tests collected yet
	@echo "Review the changes with: git diff tests/golden"

lint:          ## ruff (bug-finding rules) and bandit, as the CI lint job; needs `pip install ruff bandit`
	ruff check .
	bandit -q -c pyproject.toml -r src
