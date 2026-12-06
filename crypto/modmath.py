"""Modular arithmetic used by the member-owned implementations."""


def mod_inverse(value: int, modulus: int) -> int:
    """Return value^-1 mod modulus using the extended Euclidean algorithm."""
    value %= modulus
    if value == 0:
        raise ZeroDivisionError("0 has no modular inverse")
    old_r, r = value, modulus
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError("value and modulus are not coprime")
    return old_s % modulus


def mod_sqrt(value: int, prime: int) -> int:
    """Return a square root of value mod prime, or raise ValueError if none exists.

    Supports p = 3 (mod 4) (secp256k1) and p = 5 (mod 8) (Ed25519, Atkin's method).
    """
    value %= prime
    if value == 0:
        return 0
    if pow(value, (prime - 1) // 2, prime) != 1:
        raise ValueError("value is not a quadratic residue")
    if prime % 4 == 3:
        return pow(value, (prime + 1) // 4, prime)
    if prime % 8 == 5:
        root = pow(value, (prime + 3) // 8, prime)
        if (root * root) % prime != value:
            root = (root * pow(2, (prime - 1) // 4, prime)) % prime
        return root
    raise NotImplementedError("prime congruence class not supported")
