"""The interval-based SMB slice assembler gives exactly what the old buffer-based one gave."""
from hypothesis import given, settings
from hypothesis import strategies as st

from netsteg.extraction.smb import _assemble


def reference(chunks):
    """The assembler before the hardening (buffer as long as the highest offset), kept as the oracle."""
    if not chunks:
        return b"", False, 0
    end = max(off + len(d) for off, d in chunks)
    buf, have = bytearray(end), bytearray(end)
    for off, d in chunks:
        for i in range(len(d)):
            if not have[off + i]:
                buf[off + i] = d[i]
                have[off + i] = 1
    first_hole = have.find(0)
    if first_hole < 0:
        return bytes(buf), False, end
    return bytes(buf[:first_hole]), True, end


slices = st.lists(st.tuples(st.integers(0, 300), st.binary(max_size=60)), max_size=12)


@settings(max_examples=600, deadline=None)
@given(slices)
def test_same_bytes_holes_and_end_as_before(chunks):
    assert _assemble(chunks) == reference(chunks)


def test_in_order_slices_and_far_offsets():
    data = bytes(range(256)) * 4
    parts = [(i, data[i:i + 100]) for i in range(0, len(data), 100)]
    assert _assemble(parts[::-1]) == (data, False, len(data))
    body, hole, end = _assemble([(0, b"abc"), (1, b"XYZW"), (1 << 62, b"!")])
    assert (body, hole, end) == (b"abcZW", True, (1 << 62) + 1)
