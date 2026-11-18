# Contributing (Group 6)

## Branches
- `main` is always working and protected: no direct pushes.
- Create one branch per task, named after the task ID on the dashboard:
  `ws1/T-017-http-export`, `ws3/T-021-structural-validator`.

## Daily workflow
```bash
git checkout main && git pull
git checkout -b ws1/T-017-http-export
# ...work, commit small and often...
git push -u origin ws1/T-017-http-export
```
Then open a Pull Request on GitHub.

## Pull requests
- Title starts with the task ID: `T-017 HTTP object export and decoding`.
- At least **one teammate review** before merging; the reviewer runs the tests.
- CI (pytest) must pass.
- After merging, set the task to **Done** with the **Completed On** date in the dashboard.

## Running the tests
```bash
pip install -e ".[dev,demo]"
make test          # everything, in parallel (about 30 s)
make test-fast     # skips tests marked slow: model training and the full demo (about 15 s)
make cov           # coverage; fails under 85%, like CI
```
Without `make`: `pytest -n auto`, `pytest -n auto -m "not slow"`.

- CI runs on Ubuntu with Python 3.11, 3.12 and 3.13, and on macOS with 3.12. Nothing is skipped.
- Shared fixtures live in `tests/conftest.py`: `photo_png(seed)` for a photo-like PNG,
  `serve(handler)` for a scan-portal server that is closed after the test, and `small_capture`,
  a five-protocol capture with ground truth (10 images, 4 hiding data).
- Mark a test `@pytest.mark.slow` if it takes more than about 2 seconds.
- Tests write only under `tmp_path`; never into the repository.

## Definition of done
1. Code runs and has at least one unit test.
2. Functions have a short docstring saying what goes in and what comes out.
3. Outputs follow `docs/interfaces.md`.
4. No datasets, PCAPs, models or secrets committed.
5. Reviewed and merged into `main`.

## Reproducibility rules
- Fix and log random seeds.
- Record tool versions (Python, tshark, scikit-learn) with every experiment run.
- Hash every input file (SHA-256) before use.
- Covers and all of their stego versions always go in the same train/test split.

## Scope changes
New features outside the agreed scope are logged as an issue labelled `future-work` and need team agreement at stand-up before work starts. Feature freeze: **12 November**.
