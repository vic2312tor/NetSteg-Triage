"""requirements.txt must not drift from pyproject.toml, where the dependencies are declared.

It may be the single line ``-e .`` (install this package, so pyproject.toml decides), or
list exactly the packages in ``[project] dependencies``.
"""
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _name(spec: str) -> str:
    return re.split(r"[\s<>=!~;\[]", spec.strip(), maxsplit=1)[0].lower().replace("_", "-")


def test_requirements_match_pyproject():
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    lines = [ln.split("#", 1)[0].strip() for ln in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()]
    lines = [ln for ln in lines if ln]
    if lines == ["-e ."]:
        return
    assert sorted(map(_name, lines)) == sorted(map(_name, deps)), \
        "requirements.txt and pyproject.toml [project] dependencies differ"
