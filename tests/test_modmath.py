"""Tests for member 1 modular arithmetic implementation."""

import random
from math import isqrt

import pytest

from crypto.modmath import (
    extended_gcd,
    is_probable_prime,
    is_quadratic_residue,
    legendre_symbol,
    mod_inverse,
    mod_sqrt,
)


def _primes_below(limit: int) -> list[int]:
    """Return primes below limit using a test-local sieve."""
    result = []
    for candidate in range(2, limit):
        if all(candidate % divisor for divisor in range(2, isqrt(candidate) + 1)):
            result.append(candidate)
    return result


@pytest.mark.parametrize("prime", _primes_below(50))
def test_inverse_exhaustive_for_small_primes(prime: int) -> None:
    """Every nonzero residue has a correct inverse in a prime field."""
    for value in range(1, prime):
        inverse = mod_inverse(value, prime)
        assert value * inverse % prime == 1
        assert inverse == pow(value, -1, prime)


def test_inverse_random_256_bit_values_match_python() -> None:
    """Randomized inverse checks are deterministic and compare a separate oracle."""
    generator = random.Random(1729)
    prime = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    for _ in range(100):
        value = generator.getrandbits(256)
        assert mod_inverse(value, prime) == pow(value, -1, prime)
        shifted = value - 2**256
        assert mod_inverse(shifted, prime) == pow(shifted, -1, prime)


def test_extended_gcd_returns_bezout_coefficients() -> None:
    """The Euclidean helper returns a valid signed Bezout identity."""
    gcd, left, right = extended_gcd(-240, 46)
    assert gcd == 2
    assert -240 * left + 46 * right == gcd


@pytest.mark.parametrize("prime", [prime for prime in _primes_below(200) if prime > 2])
def test_square_roots_exhaustive_for_small_primes(prime: int) -> None:
    """Every residue and non-residue is handled against brute force."""
    squares = {value * value % prime for value in range(prime)}
    for value in range(prime):
        if value in squares:
            root = mod_sqrt(value, prime)
            assert 0 <= root <= (prime - 1) // 2
            assert root * root % prime == value
        else:
            with pytest.raises(ValueError, match="quadratic residue"):
                mod_sqrt(value, prime)


@pytest.mark.parametrize(
    "prime",
    [
        97,
        257,
        65537,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        2**255 - 19,
    ],
)
def test_square_root_large_and_non_3_mod_4_primes(prime: int) -> None:
    """Tonelli-Shanks and its fast path work across large field parameters."""
    value = pow(12345678901234567890, 2, prime)
    root = mod_sqrt(value, prime)
    assert root * root % prime == value
    assert root <= (prime - 1) // 2
    non_residue = next(
        candidate
        for candidate in range(2, 1000)
        if pow(candidate, (prime - 1) // 2, prime) == prime - 1
    )
    with pytest.raises(ValueError, match="quadratic residue"):
        mod_sqrt(non_residue, prime)


def test_square_root_zero_and_legendre_helpers() -> None:
    """Zero, quadratic residues, and non-residues have specified outcomes."""
    assert mod_sqrt(0, 97) == 0
    assert legendre_symbol(0, 97) == 0
    assert legendre_symbol(4, 97) == 1
    assert legendre_symbol(5, 97) == -1
    assert is_quadratic_residue(0, 97)
    assert is_quadratic_residue(4, 97)
    assert not is_quadratic_residue(5, 97)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, False),
        (1, False),
        (2, True),
        (3, True),
        (561, False),
        (1105, False),
        (1729, False),
        (2465, False),
        (2821, False),
        (6601, False),
        (341, False),
        (2047, False),
        (2**61 - 1, True),
    ],
)
def test_miller_rabin_known_values(value: int, expected: bool) -> None:
    """Miller-Rabin recognizes common primes, composites, and pseudoprimes."""
    assert is_probable_prime(value) is expected


def test_miller_rabin_large_curve_primes() -> None:
    """Known field and subgroup primes pass multiple large-integer rounds."""
    assert is_probable_prime(
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    )
    assert is_probable_prime(
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    )


@pytest.mark.parametrize(("value", "modulus"), [(0, 17), (6, 15), (3, 1)])
def test_inverse_rejects_noninvertible_values(value: int, modulus: int) -> None:
    """Zero, non-coprime values, and invalid moduli fail clearly."""
    with pytest.raises(ValueError, match="inverse|modulus"):
        mod_inverse(value, modulus)
