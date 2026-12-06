"""Educational ECDSA on secp256k1; Python big integers are not constant-time."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Iterator

from crypto.modmath import mod_inverse
from crypto.weierstrass import (
    SECP256K1,
    Curve,
    decode_point,
    encode_point,
    scalar_multiply_curve,
    scalar_multiply_simultaneous,
)

SCHEME_NAME = "ecdsa"
PUBLIC_KEY_SIZE = 33
SIGNATURE_SIZE = 64
CURVE = SECP256K1


def _bits2int(data: bytes, curve: Curve) -> int:
    """Keep the leftmost ``qlen`` hash bits as an integer in O(len(data)).

    The input is a byte string; the curve's subgroup order defines ``qlen``.
    """
    value = int.from_bytes(data, "big")
    excess_bits = len(data) * 8 - curve.n.bit_length()
    return value >> excess_bits if excess_bits > 0 else value


def _int2octets(value: int, curve: Curve) -> bytes:
    """Encode an in-range scalar to the order's fixed width in O(1) time.

    The value must fit in the curve-order byte length; ``to_bytes`` raises
    ``OverflowError`` otherwise.
    """
    width = (curve.n.bit_length() + 7) // 8
    return value.to_bytes(width, "big")


def _bits2octets(data: bytes, curve: Curve) -> bytes:
    """Reduce bits2int(data) modulo n and encode it in O(len(data)) time.

    ``data`` is the hash output and the curve defines the subgroup order.
    """
    return _int2octets(_bits2int(data, curve) % curve.n, curve)


def _rfc6979_nonce_candidates(
    secret: int, digest: bytes, curve: Curve, hash_name: str
) -> Iterator[int]:
    """Yield RFC 6979 section 3.2 nonce candidates in their generated order.

    The HMAC_DRBG state is initialized from int2octets(secret) and
    bits2octets(digest). Invalid candidates trigger the RFC rejection update
    before another candidate is produced. Each candidate costs a small number
    of HMAC calls. ``secret`` must be in [1, n-1], and ``hash_name`` must be
    supported by ``hashlib``.
    """
    digest_size = hashlib.new(hash_name).digest_size
    value = b"\x01" * digest_size
    key = b"\x00" * digest_size
    seed = _int2octets(secret, curve) + _bits2octets(digest, curve)
    key = hmac.new(key, value + b"\x00" + seed, hash_name).digest()
    value = hmac.new(key, value, hash_name).digest()
    key = hmac.new(key, value + b"\x01" + seed, hash_name).digest()
    value = hmac.new(key, value, hash_name).digest()

    while True:
        generated = b""
        while len(generated) * 8 < curve.n.bit_length():
            value = hmac.new(key, value, hash_name).digest()
            generated += value
        candidate = _bits2int(generated, curve)
        if 1 <= candidate < curve.n:
            yield candidate
        key = hmac.new(key, value + b"\x00", hash_name).digest()
        value = hmac.new(key, value, hash_name).digest()


def _validate_message(message: bytes) -> None:
    """Check that a message is bytes in O(1) time; otherwise raise ValueError."""
    if not isinstance(message, bytes):
        raise ValueError("message must be bytes")


def _validate_secret_key(secret_key: bytes, curve: Curve = CURVE) -> int:
    """Decode a valid fixed-width secret scalar in O(len(secret_key)) time.

    Requires a bytes value encoding an integer in [1, n-1]; violations raise
    ``ValueError``.
    """
    if not isinstance(secret_key, bytes):
        raise ValueError("secret key must be bytes")
    key_size = (curve.n.bit_length() + 7) // 8
    if len(secret_key) != key_size:
        raise ValueError(f"secret key must be exactly {key_size} bytes")
    secret = int.from_bytes(secret_key, "big")
    if not 1 <= secret < curve.n:
        raise ValueError("secret key must be in [1, n-1]")
    return secret


def keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate an ECDSA key pair, using unbiased sampling or a test seed.

    With no seed, ``secrets.randbelow`` uniformly samples [1, n-1]. A supplied
    byte seed is expanded deterministically with SHA-256 and a counter, then
    rejection-sampled without modulo reduction; it is intended only for
    reproducible tests. Both paths cost O(1) hash/random operations plus one
    scalar multiplication. Non-bytes seeds raise ``ValueError``.
    """
    if seed is None:
        secret = secrets.randbelow(CURVE.n - 1) + 1
    else:
        if not isinstance(seed, bytes):
            raise ValueError("seed must be bytes or None")
        counter = 0
        while True:
            material = hashlib.sha256(
                b"ecdsa-keygen-seed-v1" + seed + counter.to_bytes(4, "big")
            ).digest()
            secret = _bits2int(material, CURVE)
            if 1 <= secret < CURVE.n:
                break
            counter += 1
    secret_bytes = secret.to_bytes(32, "big")
    return secret_bytes, public_key_from_secret(secret_bytes)


def public_key_from_secret(secret_key: bytes) -> bytes:
    """Derive a compressed secp256k1 public key from a valid 32-byte secret.

    Scalar multiplication costs O(log(n)) group operations. Invalid secret
    encodings raise ``ValueError``.
    """
    secret = _validate_secret_key(secret_key)
    point = scalar_multiply_curve(secret, CURVE.G, CURVE)
    if point is None:
        raise ValueError("secret key produced the identity")
    return encode_point(point, CURVE)


def message_to_int(message: bytes) -> int:
    """Hash a message exactly once with SHA-256 and apply ECDSA bits2int.

    SHA-256 and integer conversion cost O(len(message)) time. Non-bytes
    messages raise ``ValueError``.
    """
    _validate_message(message)
    return _bits2int(hashlib.sha256(message).digest(), CURVE)


def encode_signature(r: int, s: int) -> bytes:
    """Encode in-range ECDSA integers as fixed-width ``r || s``.

    Both values must lie in [1, n-1]; otherwise ``ValueError`` is raised.
    Encoding costs O(1) fixed-width integer operations.
    """
    if (
        not isinstance(r, int)
        or isinstance(r, bool)
        or not isinstance(s, int)
        or isinstance(s, bool)
    ):
        raise ValueError("signature components must be integers")
    if not (1 <= r < CURVE.n and 1 <= s < CURVE.n):
        raise ValueError("signature components must be in [1, n-1]")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def decode_signature(signature: bytes) -> tuple[int, int]:
    """Decode a 64-byte fixed-width ``r || s`` signature.

    Component range validation is performed by ``verify``; malformed types
    and lengths raise ``ValueError`` here.
    """
    if not isinstance(signature, bytes) or len(signature) != SIGNATURE_SIZE:
        raise ValueError("signature must be exactly 64 bytes")
    return int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")


def _sign(
    message: bytes,
    secret_key: bytes,
    curve: Curve,
    hash_name: str,
    low_s: bool = False,
) -> tuple[int, int]:
    """Sign for an arbitrary prime-order curve and hash (RFC 6979 internal API).

    The function hashes once, uses RFC 6979 for deterministic candidates, and
    retries after zero r/s. Complexity is O(len(message) + log(n)) curve work
    plus HMAC operations. Invalid inputs and unsupported hashes raise
    ``ValueError``.
    """
    _validate_message(message)
    secret = _validate_secret_key(secret_key, curve)
    try:
        digest = hashlib.new(hash_name, message).digest()
    except (TypeError, ValueError) as error:
        raise ValueError(f"unsupported hash: {hash_name}") from error
    message_value = _bits2int(digest, curve)
    candidates = _rfc6979_nonce_candidates(secret, digest, curve, hash_name)
    while True:
        nonce = next(candidates)
        point = scalar_multiply_curve(nonce, curve.G, curve)
        if point is None:
            continue
        r = point[0] % curve.n
        if r == 0:
            continue
        s = mod_inverse(nonce, curve.n) * (message_value + r * secret) % curve.n
        if s == 0:
            continue
        if low_s:
            s = min(s, curve.n - s)
        return r, s


def sign(msg: bytes, sk: bytes, **opts: object) -> bytes:
    """Sign a message, defaulting to RFC 6979 SHA-256 and low-s normalization.

    Supported options are ``k`` (an explicitly supplied demo nonce) and
    ``low_s`` (default True). Messages and secret keys must be bytes; secret
    keys must encode a scalar in [1, n-1]. Explicit nonces must be integer
    scalars in [1, n-1]. Invalid inputs raise ``ValueError``. Signing costs
    O(len(msg) + log(n)) curve work and is not constant-time.
    """
    unknown_options = set(opts) - {"k", "low_s"}
    if unknown_options:
        raise ValueError(f"unsupported signing option: {sorted(unknown_options)[0]}")
    low_s = opts.get("low_s", True)
    if not isinstance(low_s, bool):
        raise ValueError("low_s must be a bool")
    _validate_message(msg)
    secret = _validate_secret_key(sk)
    nonce = opts.get("k")
    if nonce is not None:
        if (
            not isinstance(nonce, int)
            or isinstance(nonce, bool)
            or not 1 <= nonce < CURVE.n
        ):
            raise ValueError("k must be an integer in [1, n-1]")
        message_value = message_to_int(msg)
        point = scalar_multiply_curve(nonce, CURVE.G, CURVE)
        if point is None:
            raise ValueError("k produced the identity")
        r = point[0] % CURVE.n
        if r == 0:
            raise ValueError("k produced r = 0")
        s = mod_inverse(nonce, CURVE.n) * (message_value + r * secret) % CURVE.n
        if s == 0:
            raise ValueError("k produced s = 0")
        if low_s:
            s = min(s, CURVE.n - s)
        return encode_signature(r, s)
    r, s = _sign(msg, sk, CURVE, "sha256", low_s)
    return encode_signature(r, s)


def verify(msg: bytes, sig: bytes, pk: bytes, **opts: object) -> bool:
    """Verify ECDSA without raising on malformed input.

    Accepts optional ``require_low_s`` (default True). It rejects malformed
    encodings, out-of-range components, invalid points, and the identity
    result. Verification costs O(len(msg) + log(n)) curve work, including one
    simultaneous multiplication, and is not constant-time.
    """
    if set(opts) - {"require_low_s"}:
        return False
    require_low_s = opts.get("require_low_s", True)
    if not isinstance(require_low_s, bool):
        return False
    if not isinstance(msg, bytes) or not isinstance(sig, bytes) or not isinstance(pk, bytes):
        return False
    if len(sig) != SIGNATURE_SIZE or len(pk) != PUBLIC_KEY_SIZE:
        return False
    try:
        r, s = decode_signature(sig)
    except ValueError:
        return False
    if not (1 <= r < CURVE.n and 1 <= s < CURVE.n):
        return False
    if require_low_s and s > CURVE.n // 2:
        return False
    try:
        public_point = decode_point(pk, CURVE)
    except ValueError:
        return False
    message_value = message_to_int(msg)
    inverse_s = mod_inverse(s, CURVE.n)
    first_scalar = message_value * inverse_s % CURVE.n
    second_scalar = r * inverse_s % CURVE.n
    result = scalar_multiply_simultaneous(
        first_scalar, CURVE.G, second_scalar, public_point, CURVE
    )
    return result is not None and result[0] % CURVE.n == r
