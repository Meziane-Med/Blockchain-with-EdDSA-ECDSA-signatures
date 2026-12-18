"""Tests for Ed25519 key derivation (RFC 8032, section 5.1.5)."""

import hashlib

import pytest

from crypto.edwards import B, decode_point, is_on_curve, l, scalar_multiply
from crypto.eddsa_scheme import expand_seed, keygen


def test_clamping():
    for i in range(20):
        a, prefix = expand_seed(bytes([i]) * 32)
        assert a & 7 == 0  # multiple of the cofactor 8
        assert a >> 254 == 1  # bit 254 set, bit 255 clear
        assert len(prefix) == 32


def test_prefix_is_second_half_of_hash():
    seed = bytes(range(32))
    _, prefix = expand_seed(seed)
    assert prefix == hashlib.sha512(seed).digest()[32:]


def test_keygen_deterministic_and_valid():
    seed = bytes(range(32))
    sk, pk = keygen(seed)
    assert sk == seed and len(pk) == 32
    assert keygen(seed) == (sk, pk)
    point = decode_point(pk)
    assert is_on_curve(point)
    a, _ = expand_seed(seed)
    assert point == scalar_multiply(a % l, B)  # a*B == (a mod l)*B


def test_random_keygen_differs():
    assert keygen()[0] != keygen()[0]


def test_bad_seed_length():
    with pytest.raises(ValueError):
        keygen(b"\x00" * 31)
