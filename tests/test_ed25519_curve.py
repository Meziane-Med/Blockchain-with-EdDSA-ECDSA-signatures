"""Tests for Ed25519 constants and curve arithmetic (RFC 8032, section 5.1)."""

import pytest

from crypto.edwards import (
    IDENTITY,
    B,
    By,
    d,
    decode_point,
    encode_point,
    is_on_curve,
    l,
    p,
    point_add,
    scalar_multiply,
)


def test_constants():
    assert p == 2**255 - 19
    assert (d * 121666 + 121665) % p == 0  # d = -121665/121666
    assert By == 4 * pow(5, -1, p) % p  # By = 4/5
    assert l == 7237005577332262213973186563042994240857116359379907606001950938285454250989
    assert is_on_curve(B)
    assert pow(2, p - 1, p) == 1


def test_order_of_base_point():
    assert scalar_multiply(l, B) == IDENTITY
    assert scalar_multiply(l - 1, B) != IDENTITY
    assert point_add(scalar_multiply(l - 1, B), B) == IDENTITY


def test_group_laws():
    assert point_add(B, IDENTITY) == B
    assert point_add(B, B) == scalar_multiply(2, B)
    assert point_add(scalar_multiply(3, B), scalar_multiply(5, B)) == scalar_multiply(8, B)
    assert is_on_curve(scalar_multiply(12345, B))


def test_base_point_encoding_matches_rfc():
    # B encodes to 0x5866...6666 (y = 4/5, x even).
    expected = "5866666666666666666666666666666666666666666666666666666666666666"
    assert encode_point(B).hex() == expected


def test_encode_decode_roundtrip():
    for k in (1, 2, 3, 99, l - 1):
        pt = scalar_multiply(k, B)
        assert decode_point(encode_point(pt)) == pt


def test_decode_rejects_invalid():
    with pytest.raises(ValueError):
        decode_point(b"\x00" * 31)
    with pytest.raises(ValueError):
        decode_point((p).to_bytes(32, "little"))  # y = p, non-canonical
    with pytest.raises(ValueError):
        decode_point((1 | 1 << 255).to_bytes(32, "little"))  # x = 0 with sign bit set
