"""Ed25519 scheme contract; algorithm implementation belongs to member 2."""

import hashlib
import os

from crypto.edwards import (
    IDENTITY,
    B,
    decode_point,
    encode_point,
    l,
    point_add,
    scalar_multiply,
)

SCHEME_NAME = "eddsa"
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64


def expand_seed(seed: bytes) -> tuple[int, bytes]:
    """Hash the seed and split it into (clamped scalar a, nonce prefix) (RFC 8032, 5.1.5).

    h = SHA-512(seed); the first 32 bytes become the secret scalar after clamping,
    the last 32 bytes (prefix) are mixed into the deterministic nonce r = H(prefix || M).
    """
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8  # clear bits 0,1,2 (cofactor 8) and bit 255
    a |= 1 << 254  # set bit 254 (constant-time-friendly fixed length)
    return a, h[32:]


def keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (secret key = 32-byte seed, public key = encode(a*B)) (RFC 8032, section 5.1.5)."""
    if seed is None:
        seed = os.urandom(32)
    a, _prefix = expand_seed(seed)
    public_key = encode_point(scalar_multiply(a, B))
    return seed, public_key


def _sha512_mod_l(data: bytes) -> int:
    """SHA-512 interpreted as a little-endian integer, reduced mod l."""
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % l


def is_small_order(point: tuple[int, int]) -> bool:
    """Return whether [8]P is the neutral element (P lies in the torsion subgroup)."""
    return scalar_multiply(8, point) == IDENTITY


def sign(msg: bytes, sk: bytes, **opts: object) -> bytes:
    """Ed25519 signature R || S, 64 bytes (RFC 8032, section 5.1.6).

    r = H(prefix || M) mod l      (deterministic nonce: no RNG, no nonce reuse)
    R = r*B
    k = H(R || A || M) mod l
    S = (r + k*a) mod l
    """
    a, prefix = expand_seed(sk)
    public_key = encode_point(scalar_multiply(a, B))
    r = _sha512_mod_l(prefix + msg)
    encoded_r = encode_point(scalar_multiply(r, B))
    k = _sha512_mod_l(encoded_r + public_key + msg)
    s = (r + k * a) % l
    return encoded_r + s.to_bytes(32, "little")


def verify(msg: bytes, sig: bytes, pk: bytes, **opts: object) -> bool:
    """Verify an Ed25519 signature (RFC 8032, section 5.1.7); False on any malformed input.

    Checks, in order: lengths; A and R decode to valid curve points; S < l
    (rejects the malleable S + l); A is not of small order; then the
    COFACTORED equation [8][S]B == [8]R + [8][k]A.
    """
    if len(sig) != SIGNATURE_SIZE or len(pk) != PUBLIC_KEY_SIZE:
        return False
    try:
        a_point = decode_point(pk)
        r_point = decode_point(sig[:32])
    except ValueError:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= l:
        return False
    if is_small_order(a_point):
        return False
    k = _sha512_mod_l(sig[:32] + pk + msg)
    left = scalar_multiply(8 * s, B)
    right = point_add(scalar_multiply(8, r_point), scalar_multiply(8 * k, a_point))
    return left == right
