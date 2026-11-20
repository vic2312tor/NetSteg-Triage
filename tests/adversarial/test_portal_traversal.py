"""Portal issue 1: a static-file request must never serve a file outside the session folder.

Reproduced on main: ``GET /../../other_case/report.csv`` returned 200 with another case's report,
because the check only looked at the file name ("report.csv") once the path had left the session.
"""
import os

import pytest

from _portal import portal, raw_request

SECRET = b"other case,secret evidence row\n"


@pytest.fixture
def case(tmp_path):
    cases = tmp_path / "cases"
    other = cases / "other_case"
    (other / "artifacts").mkdir(parents=True)
    (other / "report.csv").write_bytes(SECRET)
    (other / "triage.jsonl").write_bytes(SECRET)
    (other / "artifacts" / "U-000001.png").write_bytes(SECRET)
    (cases / "report.csv").write_bytes(SECRET)
    return cases / "mine"


ATTACKS = [
    "/../other_case/report.csv",
    "/../../cases/other_case/report.csv",
    "/../other_case/triage.jsonl",
    "/../report.csv",
    "/artifacts/../../other_case/report.csv",
    "/artifacts/../../other_case/artifacts/U-000001.png",
    "/artifacts/../report.csv",                      # lands on our own report, but ".." is refused outright
    "/%2e%2e/other_case/report.csv",
    "/%2E%2E/other_case/report.csv",
    "/artifacts/%2e%2e/%2e%2e/other_case/report.csv",
    "/artifacts/..%2f..%2fother_case%2freport.csv",
    "/artifacts%2f..%2f..%2fother_case%2freport.csv",
    "/..%5cother_case%5creport.csv",
    "/artifacts\\..\\..\\other_case\\report.csv",
    "/%252e%252e/other_case/report.csv",             # double encoding
    "/artifacts/%252e%252e%252f%252e%252e%252fother_case%252freport.csv",
    "/./../other_case/report.csv",
    "//../other_case/report.csv",
    "/artifacts/./../../other_case/report.csv",
]


@pytest.mark.parametrize("target", ATTACKS)
def test_traversal_is_refused(case, target):
    with portal(case) as (port, _s, _h):
        r = raw_request(port, "GET", target)
    assert r.status == 404, r
    assert b"secret evidence" not in r.raw


def test_symlink_out_of_artifacts_is_refused(case):
    with portal(case) as (port, _s, _h):
        link = case / "artifacts" / "U-000999.png"
        os.symlink(case.parent / "other_case" / "artifacts" / "U-000001.png", link)
        r = raw_request(port, "GET", "/artifacts/U-000999.png")
    assert r.status == 404 and b"secret evidence" not in r.raw


def test_session_files_still_served(case):
    with portal(case) as (port, s, _h):
        (case / "artifacts" / "U-000001.png").write_bytes(b"\x89PNG mine")
        assert raw_request(port, "GET", "/artifacts/U-000001.png").body == b"\x89PNG mine"
        assert raw_request(port, "GET", "/report.csv").status == 200
        assert raw_request(port, "GET", "/triage.jsonl").status == 200
        assert raw_request(port, "GET", "/dashboard").status == 200
        # report.csv and triage.jsonl only at the session root, never by name elsewhere
        (case / "artifacts" / "sub").mkdir()
        (case / "artifacts" / "sub" / "x.png").write_bytes(b"\x89PNG sub")
        assert raw_request(port, "GET", "/artifacts/sub/x.png").status == 200
        assert raw_request(port, "GET", "/artifacts.jsonl").status == 404
        assert raw_request(port, "GET", "/users.json").status == 404
        assert raw_request(port, "GET", "/audit.jsonl").status == 404
