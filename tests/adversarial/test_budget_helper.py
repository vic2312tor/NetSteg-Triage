"""The budget helper runs scripts of any size.

Tests embed their hostile bytes in the child's script. Passed as one ``-c`` argument,
a script over 128 KB failed on Linux ("Argument list too long", MAX_ARG_STRLEN) and one
over about 1 MB on macOS (ARG_MAX); the script is now written to a file.
"""
from _budget import run_in_budget


def test_a_multi_megabyte_script_runs_in_budget():
    blob = bytes(range(256)) * 2400                   # 614 KB; its repr is about 2.4 MB of script
    res = run_in_budget(f"blob = {blob!r}\nresult = {{'n': len(blob)}}")
    assert res["n"] == len(blob)
