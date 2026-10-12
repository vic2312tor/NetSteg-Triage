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
New features outside the tiers in the README are logged as an issue labelled `future-work` and need team agreement at stand-up before work starts. Feature freeze: **12 November**.
