"""Tests for generic short-Weierstrass curve arithmetic and SEC 1 encoding."""

import random

import pytest
from ecdsa import NIST256p, SECP256k1
from ecdsa.ellipticcurve import INFINITY

from crypto.modmath import is_probable_prime
from crypto.weierstrass import (
    NIST_P256,
    SECP256K1,
    Curve,
    decode_point,
    encode_point,
    point_add_affine,
    point_double_affine,
    point_negate,
    point_on_curve,
    scalar_multiply_affine,
    scalar_multiply_curve,
    scalar_multiply_simultaneous,
)

TOY_CURVE = Curve("toy", 17, 0, 1, (6, 8), 18, 1)


def _all_points(curve: Curve) -> list[tuple[int, int] | None]:
    """Enumerate all affine points on a tiny curve by brute force."""
    points = [
        (x, y)
        for x in range(curve.p)
        for y in range(curve.p)
        if (y * y - (x**3 + curve.a * x + curve.b)) % curve.p == 0
    ]
    return [None, *points]


def test_toy_curve_group_axioms_and_scalar_multiplication() -> None:
    """Every toy-curve point satisfies the group laws and repeated addition."""
    points = _all_points(TOY_CURVE)
    assert len(points) == 18
    identity = None
    for point in points:
        assert point_on_curve(point, TOY_CURVE)
        assert point_add_affine(identity, point, TOY_CURVE) == point
        assert point_add_affine(point, identity, TOY_CURVE) == point
        inverse = point_negate(point, TOY_CURVE)
        assert point_add_affine(point, inverse, TOY_CURVE) is identity
        assert point_add_affine(point, inverse, TOY_CURVE) == identity
        for other in points:
            added = point_add_affine(point, other, TOY_CURVE)
            assert added in points
            assert added == point_add_affine(other, point, TOY_CURVE)
            for third in points:
                left = point_add_affine(added, third, TOY_CURVE)
                right = point_add_affine(
                    point, point_add_affine(other, third, TOY_CURVE), TOY_CURVE
                )
                assert left == right
        repeated = identity
        for scalar in range(TOY_CURVE.n + 1):
            assert scalar_multiply_affine(scalar, point, TOY_CURVE) == repeated
            repeated = point_add_affine(repeated, point, TOY_CURVE)


def test_toy_curve_infinity_inverse_and_zero_y_edges() -> None:
    """Infinity, inverses, order boundaries, zero scalar, and y=0 are handled."""
    assert point_add_affine(None, None, TOY_CURVE) is None
    assert point_double_affine(None, TOY_CURVE) is None
    assert point_add_affine(TOY_CURVE.G, point_negate(TOY_CURVE.G, TOY_CURVE), TOY_CURVE) is None
    assert point_double_affine((16, 0), TOY_CURVE) is None
    assert scalar_multiply_curve(0, TOY_CURVE.G, TOY_CURVE) is None
    assert scalar_multiply_curve(TOY_CURVE.n, TOY_CURVE.G, TOY_CURVE) is None
    assert scalar_multiply_curve(TOY_CURVE.n + 1, TOY_CURVE.G, TOY_CURVE) == TOY_CURVE.G
    assert scalar_multiply_curve(-1, TOY_CURVE.G, TOY_CURVE) == point_negate(
        TOY_CURVE.G, TOY_CURVE
    )


@pytest.mark.parametrize(
    ("curve", "reference_curve"),
    [(SECP256K1, SECP256k1), (NIST_P256, NIST256p)],
)
def test_curve_constants_and_reference_scalar_multiplication(
    curve: Curve, reference_curve: object
) -> None:
    """Curve constants pass mathematical checks and agree with ecdsa reference."""
    assert is_probable_prime(curve.p)
    assert is_probable_prime(curve.n)
    assert point_on_curve(curve.G, curve)
    assert scalar_multiply_curve(curve.n, curve.G, curve) is None
    discriminant = (4 * curve.a**3 + 27 * curve.b**2) % curve.p
    assert discriminant != 0
    curve_order = curve.h * curve.n
    hasse_difference = curve_order - (curve.p + 1)
    assert hasse_difference**2 <= 4 * curve.p

    generator = reference_curve.generator
    random_source = random.Random(curve.p)
    for _ in range(24):
        scalar = random_source.randrange(0, curve.n)
        expected = generator * scalar
        expected_point = None if expected == INFINITY else (
            expected.x(),
            expected.y(),
        )
        assert scalar_multiply_curve(scalar, curve.G, curve) == expected_point


@pytest.mark.parametrize("curve", [TOY_CURVE, SECP256K1, NIST_P256])
def test_affine_jacobian_and_shamir_agree(curve: Curve) -> None:
    """The optimized scalar and simultaneous paths match affine formulas."""
    random_source = random.Random(curve.p)
    for _ in range(20):
        first = random_source.randrange(0, curve.n)
        second = random_source.randrange(0, curve.n)
        first_point = scalar_multiply_curve(
            random_source.randrange(1, curve.n), curve.G, curve
        )
        second_point = scalar_multiply_curve(
            random_source.randrange(1, curve.n), curve.G, curve
        )
        assert scalar_multiply_curve(first, first_point, curve) == scalar_multiply_affine(
            first, first_point, curve
        )
        expected = point_add_affine(
            scalar_multiply_affine(first, first_point, curve),
            scalar_multiply_affine(second, second_point, curve),
            curve,
        )
        assert scalar_multiply_simultaneous(
            first, first_point, second, second_point, curve
        ) == expected


@pytest.mark.parametrize("curve", [SECP256K1, NIST_P256])
def test_compressed_point_round_trip(curve: Curve) -> None:
    """SEC 1 compression round-trips deterministic random generator multiples."""
    random_source = random.Random(curve.p + 1)
    for _ in range(30):
        point = scalar_multiply_curve(random_source.randrange(1, curve.n), curve.G, curve)
        assert point is not None
        encoded = encode_point(point, curve)
        assert len(encoded) == 33
        assert decode_point(encoded, curve) == point


def test_compressed_point_rejects_malformed_inputs() -> None:
    """Length, prefix, field range, identity, and non-residue failures are rejected."""
    with pytest.raises(ValueError):
        decode_point(b"")
    with pytest.raises(ValueError, match="prefix"):
        decode_point(b"\x04" + bytes(32))
    with pytest.raises(ValueError, match="outside"):
        decode_point(b"\x02" + SECP256K1.p.to_bytes(32, "big"))
    with pytest.raises(ValueError, match="prefix"):
        decode_point(b"\x00" + bytes(32))
    with pytest.raises(ValueError, match="infinity"):
        encode_point(None)
    x = next(
        candidate
        for candidate in range(1000)
        if pow(
            (candidate**3 + SECP256K1.a * candidate + SECP256K1.b)
            % SECP256K1.p,
            (SECP256K1.p - 1) // 2,
            SECP256K1.p,
        )
        == SECP256K1.p - 1
    )
    with pytest.raises(ValueError, match="curve point"):
        decode_point(b"\x02" + x.to_bytes(32, "big"))


def test_curve_rejects_invalid_points_and_scalars() -> None:
    """Point arithmetic refuses off-curve inputs and noninteger scalars."""
    with pytest.raises(ValueError, match="not on the curve"):
        point_add_affine((1, 1), None, TOY_CURVE)
    with pytest.raises(ValueError, match="integer"):
        scalar_multiply_curve(1.5, TOY_CURVE.G, TOY_CURVE)  # type: ignore[arg-type]
