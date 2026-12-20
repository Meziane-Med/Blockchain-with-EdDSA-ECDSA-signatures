"""Extended-coordinate Ed25519 arithmetic must equal the affine reference exactly.

The affine functions (``*_affine``) are the original implementation, kept
unchanged as a reference. Every check compares public affine outputs, so any
difference in results would show up as a failing assertion.
"""

import random

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nacl.signing import SigningKey

from crypto import eddsa_scheme, edwards
from crypto.edwards import (
    IDENTITY,
    B,
    decode_point,
    encode_point,
    extended_add,
    extended_double,
    extended_equal,
    from_extended,
    is_on_curve,
    l,
    p,
    point_add,
    point_add_affine,
    scalar_multiply,
    scalar_multiply_affine,
    to_extended,
)

RNG = random.Random(255_19)


def _decodable_points(count: int, rng: random.Random) -> list[tuple[int, int]]:
    """Arbitrary curve points (usually with a torsion component) from random y."""
    points = []
    while len(points) < count:
        try:
            points.append(decode_point(rng.randbytes(32)))
        except ValueError:
            continue
    return points


def _torsion_points() -> set[tuple[int, int]]:
    """The 8 small-order points: [l]P for arbitrary P, closed under affine addition."""
    found = {IDENTITY}
    for point in _decodable_points(6, random.Random(8)):
        found.add(scalar_multiply_affine(l, point))
    changed = True
    while changed:
        changed = False
        for a in list(found):
            for b in list(found):
                c = point_add_affine(a, b)
                if c not in found:
                    found.add(c)
                    changed = True
    return found


TORSION = sorted(_torsion_points())

# 300 (scalar, point) pairs: 20 multiples of B (prime-order subgroup) and 280
# arbitrary decoded points (most carry a small-order component).
_POINTS = [scalar_multiply_affine(RNG.randrange(1, l), B) for _ in range(20)]
_POINTS += _decodable_points(280, RNG)
PAIRS = [(RNG.randrange(0, 2**256), point) for point in _POINTS]

EDGE_SCALARS = [0, 1, 2, 7, 8, l - 1, l, l + 1, 2**255 - 1, 2**256 - 1]


def test_pair_count() -> None:
    assert len(PAIRS) >= 300


def test_random_pairs_match_affine() -> None:
    for scalar, point in PAIRS:
        assert scalar_multiply(scalar, point) == scalar_multiply_affine(scalar, point)


@pytest.mark.parametrize("scalar", EDGE_SCALARS)
def test_edge_scalars_match_affine(scalar: int) -> None:
    mixed = _decodable_points(1, random.Random(scalar % 1000))[0]
    for point in (B, IDENTITY, mixed, *TORSION):
        assert scalar_multiply(scalar, point) == scalar_multiply_affine(scalar, point)


def test_negative_scalar_still_rejected() -> None:
    with pytest.raises(ValueError):
        scalar_multiply(-1, B)
    with pytest.raises(ValueError):
        scalar_multiply_affine(-1, B)


def test_identity_behaviour() -> None:
    assert scalar_multiply(0, B) == IDENTITY
    assert scalar_multiply(l, B) == IDENTITY
    assert point_add(B, IDENTITY) == B
    assert point_add(IDENTITY, IDENTITY) == IDENTITY
    assert from_extended((0, 5, 5, 0)) == IDENTITY  # (0, Z, Z, 0) for any Z != 0


def test_torsion_points_computed() -> None:
    assert len(TORSION) == 8
    for point in TORSION:
        assert is_on_curve(point)
        assert scalar_multiply(8, point) == IDENTITY
        assert eddsa_scheme.is_small_order(point)


def test_add_matches_affine_on_random_points() -> None:
    points = _POINTS[:60] + TORSION
    for a, b in zip(points, reversed(points)):
        assert point_add(a, b) == point_add_affine(a, b)
        assert point_add(a, b) == point_add(b, a)


def test_add_self_equals_double() -> None:
    for point in _POINTS[:50] + TORSION:
        ext = to_extended(point)
        assert from_extended(extended_add(ext, ext)) == from_extended(extended_double(ext))
        assert from_extended(extended_double(ext)) == point_add_affine(point, point)


def test_add_negation_gives_identity() -> None:
    for x, y in _POINTS[:50] + TORSION:
        negated = ((-x) % p, y)
        assert point_add(negated, (x, y)) == IDENTITY
        assert point_add_affine(negated, (x, y)) == IDENTITY


def test_cross_multiplication_equality() -> None:
    for point in _POINTS[:30]:
        ext = to_extended(point)
        z = RNG.randrange(1, p)
        scaled = tuple(c * z % p for c in ext)
        assert extended_equal(ext, scaled)
        assert from_extended(scaled) == point
        other = to_extended(point_add(point, B))
        assert not extended_equal(ext, other)


def test_extended_t_invariant() -> None:
    """x*y = T/Z, i.e. X*Y == T*Z, holds after every addition and doubling."""
    ext = to_extended(B)
    for _ in range(40):
        ext = extended_add(extended_double(ext), to_extended(B))
        x, y, z, t = ext
        assert (x * y - t * z) % p == 0


def test_encode_decode_round_trip() -> None:
    for scalar, point in PAIRS[:80]:
        result = scalar_multiply(scalar, point)
        assert is_on_curve(result)
        assert decode_point(encode_point(result)) == result


def test_public_api_unchanged() -> None:
    for name in ("point_add", "scalar_multiply", "is_on_curve", "encode_point", "decode_point"):
        assert callable(getattr(edwards, name))
    assert isinstance(scalar_multiply(5, B), tuple) and len(scalar_multiply(5, B)) == 2


# --- Byte-for-byte agreement with reference libraries (200 seeds) ---

_KEY_RNG = random.Random(32_8032)
KEY_CASES = [
    (_KEY_RNG.randbytes(32), _KEY_RNG.randbytes(_KEY_RNG.choice([0, 1, 32, 64, 333])))
    for _ in range(200)
]


def test_keys_and_signatures_match_cryptography_and_pynacl() -> None:
    for seed, msg in KEY_CASES:
        _, pk = eddsa_scheme.keygen(seed)
        sig = eddsa_scheme.sign(msg, seed)
        ref = Ed25519PrivateKey.from_private_bytes(seed)
        ref_pk = ref.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        nacl_key = SigningKey(seed)
        assert pk == ref_pk == bytes(nacl_key.verify_key)
        assert sig == ref.sign(msg) == nacl_key.sign(msg).signature
        assert eddsa_scheme.verify(msg, sig, pk)


def test_scheme_output_matches_affine_scheme(monkeypatch: pytest.MonkeyPatch) -> None:
    """Swap the affine reference back into the scheme: same bytes as the new code."""
    cases = KEY_CASES[:20]
    new = [(eddsa_scheme.keygen(s)[1], eddsa_scheme.sign(m, s)) for s, m in cases]
    monkeypatch.setattr(eddsa_scheme, "scalar_multiply", scalar_multiply_affine)
    monkeypatch.setattr(eddsa_scheme, "point_add", point_add_affine)
    old = [(eddsa_scheme.keygen(s)[1], eddsa_scheme.sign(m, s)) for s, m in cases]
    assert new == old


def test_malformed_inputs_return_false() -> None:
    seed, msg = KEY_CASES[0]
    _, pk = eddsa_scheme.keygen(seed)
    sig = eddsa_scheme.sign(msg, seed)
    s = int.from_bytes(sig[32:], "little")
    assert eddsa_scheme.verify(msg, sig[:-1], pk) is False
    assert eddsa_scheme.verify(msg, sig + b"\x00", pk) is False
    assert eddsa_scheme.verify(msg, sig[:32] + (s + l).to_bytes(32, "little"), pk) is False
    assert eddsa_scheme.verify(msg, sig[:32] + l.to_bytes(32, "little"), pk) is False
    bad_point = None
    for y in range(2, 100):
        candidate = y.to_bytes(32, "little")
        try:
            decode_point(candidate)
        except ValueError:
            bad_point = candidate
            break
    assert bad_point is not None
    assert eddsa_scheme.verify(msg, bad_point + sig[32:], pk) is False
    assert eddsa_scheme.verify(msg, sig, bad_point) is False
