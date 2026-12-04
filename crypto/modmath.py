"""Educational modular arithmetic helpers; algorithms are not constant-time."""

from __future__ import annotations

from collections.abc import Iterable


def extended_gcd(left: int, right: int) -> tuple[int, int, int]:
    """Return ``(g, x, y)`` such that ``g = left*x + right*y``.

    The iterative Euclidean algorithm computes the greatest common divisor
    and Bezout coefficients in O(log(min(|left|, |right|))) divisions.
    Integer inputs are required; this function raises ``TypeError`` otherwise.
    """
    if not isinstance(left, int) or not isinstance(right, int):
        raise TypeError("extended_gcd arguments must be integers")
    old_r, r = abs(left), abs(right)
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    if left < 0:
        old_s = -old_s
    if right < 0:
        old_t = -old_t
    return old_r, old_s, old_t


def mod_inverse(value: int, modulus: int) -> int:
    """Return the inverse of ``value`` modulo ``modulus`` using extended Euclid.

    The input is normalized modulo the modulus. The modulus must exceed one
    and the normalized value must be coprime to it; otherwise ``ValueError``
    is raised. The algorithm takes O(log(modulus)) divisions.
    """
    if not isinstance(value, int) or not isinstance(modulus, int):
        raise TypeError("value and modulus must be integers")
    if modulus <= 1:
        raise ValueError("modulus must be greater than one")
    normalized = value % modulus
    gcd, coefficient, _ = extended_gcd(normalized, modulus)
    if gcd != 1:
        raise ValueError("modular inverse does not exist")
    return coefficient % modulus


def legendre_symbol(value: int, prime: int) -> int:
    """Return the Legendre symbol ``(value | prime)`` using Euler's criterion.

    ``prime`` must be an odd prime. The result is 0 for zero modulo ``prime``,
    1 for a nonzero quadratic residue, and -1 for a non-residue. Computation
    uses O(log(prime)) modular multiplications; invalid field moduli raise
    ``ValueError``.
    """
    if not isinstance(value, int) or not isinstance(prime, int):
        raise TypeError("value and prime must be integers")
    if prime <= 2 or prime % 2 == 0:
        raise ValueError("prime must be an odd prime")
    residue = value % prime
    if residue == 0:
        return 0
    result = pow(residue, (prime - 1) // 2, prime)
    if result == 1:
        return 1
    if result == prime - 1:
        return -1
    raise ValueError("modulus is not prime")


def is_quadratic_residue(value: int, prime: int) -> bool:
    """Return whether ``value`` is a square modulo an odd prime.

    Euler's criterion costs O(log(prime)) modular multiplications; ``prime``
    must be an odd prime or ``ValueError`` is raised.
    """
    return legendre_symbol(value, prime) >= 0


def _small_primes() -> Iterable[int]:
    """Yield the small primes used to screen Miller-Rabin inputs."""
    return (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime(value: int, rounds: int = 16) -> bool:
    """Test primality with small-prime division and Miller-Rabin rounds.

    The test is exact for inputs below 2**64 using the first seven
    deterministic Miller-Rabin bases and probabilistic for larger integers,
    using ``rounds`` fixed bases. Cost is O(rounds * log(value)) modular
    multiplications. Non-integers and nonpositive rounds raise ``ValueError``.
    """
    if not isinstance(value, int) or not isinstance(rounds, int):
        raise ValueError("value and rounds must be integers")
    if rounds < 1:
        raise ValueError("rounds must be positive")
    if value < 2:
        return False
    for prime in _small_primes():
        if value == prime:
            return True
        if value % prime == 0:
            return False

    odd_part = value - 1
    powers_of_two = 0
    while odd_part % 2 == 0:
        powers_of_two += 1
        odd_part //= 2

    deterministic_bases = (2, 325, 9375, 28178, 450775, 9780504, 1795265022)
    if value < 2**64:
        bases = deterministic_bases
    else:
        bases = tuple(range(2, 2 + rounds))
    for base in bases:
        base %= value
        if base in (0, 1):
            continue
        witness = pow(base, odd_part, value)
        if witness in (1, value - 1):
            continue
        for _ in range(powers_of_two - 1):
            witness = witness * witness % value
            if witness == value - 1:
                break
        else:
            return False
    return True


def mod_sqrt(value: int, prime: int) -> int:
    """Return the canonical square root of ``value`` modulo an odd prime.

    Tonelli-Shanks handles all odd prime congruence classes, with the direct
    exponentiation shortcut for primes congruent to 3 modulo 4. The returned
    root is the smaller of the two roots, hence ``0 <= root <= (prime-1)/2``.
    The precondition is that ``prime`` is an odd prime; non-residues and
    invalid moduli raise ``ValueError``. Complexity is O(log(prime)) modular
    multiplications in the common shortcut and O(s*log(prime)) otherwise,
    where ``s`` is the 2-adic valuation of ``prime - 1``.
    """
    if not isinstance(value, int) or not isinstance(prime, int):
        raise TypeError("value and prime must be integers")
    if prime <= 2 or prime % 2 == 0:
        raise ValueError("prime must be an odd prime")
    residue = value % prime
    if residue == 0:
        return 0
    if legendre_symbol(residue, prime) != 1:
        raise ValueError("value is not a quadratic residue modulo prime")
    if prime % 4 == 3:
        root = pow(residue, (prime + 1) // 4, prime)
        return min(root, prime - root)

    odd_part = prime - 1
    powers_of_two = 0
    while odd_part % 2 == 0:
        powers_of_two += 1
        odd_part //= 2

    non_residue = 2
    while legendre_symbol(non_residue, prime) != -1:
        non_residue += 1
    c = pow(non_residue, odd_part, prime)
    root = pow(residue, (odd_part + 1) // 2, prime)
    remainder = pow(residue, odd_part, prime)
    exponent = powers_of_two

    while remainder != 1:
        index = 1
        squared = remainder * remainder % prime
        while index < exponent and squared != 1:
            squared = squared * squared % prime
            index += 1
        if index == exponent:
            raise ValueError("value is not a quadratic residue modulo prime")
        adjustment = pow(c, 1 << (exponent - index - 1), prime)
        root = root * adjustment % prime
        c = adjustment * adjustment % prime
        remainder = remainder * c % prime
        exponent = index

    return min(root, prime - root)
