"""Educational short-Weierstrass curve arithmetic; Python integers are not constant-time."""

from __future__ import annotations

from dataclasses import dataclass

from crypto.modmath import mod_inverse, mod_sqrt

Point = tuple[int, int] | None
JacobianPoint = tuple[int, int, int] | None


@dataclass(frozen=True)
class Curve:
    """Short-Weierstrass curve parameters over a prime field.

    ``G`` is the subgroup generator, ``n`` its order, and ``h`` the cofactor.
    Curve parameters must describe a nonsingular curve over an odd prime
    field. Arithmetic is O(log(k)) group operations for scalar ``k``.
    """

    name: str
    p: int
    a: int
    b: int
    G: tuple[int, int]
    n: int
    h: int


# Initially transcribed from python-ecdsa's SECP256k1 parameters; verified
# field-by-field against SEC 2 v2.0, section 2.4.1.
SECP256K1 = Curve(
    "secp256k1",
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    0,
    7,
    (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    1,
)

# Initially transcribed from python-ecdsa's NIST256p parameters; verified
# field-by-field against SEC 2 v2.0, section 2.4.2. The PDF represents a as
# p-3, while this module stores the equivalent field coefficient -3.
NIST_P256 = Curve(
    "secp256r1",
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    -3,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    (
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    1,
)


def point_on_curve(point: Point, curve: Curve = SECP256K1) -> bool:
    """Return whether a finite point or infinity belongs to ``curve``.

    The check directly evaluates ``y**2 = x**3 + a*x + b (mod p)`` and costs
    O(1) modular arithmetic operations. Malformed coordinates return False.
    """
    if point is None:
        return True
    if (
        not isinstance(point, tuple)
        or len(point) != 2
        or not all(isinstance(value, int) for value in point)
    ):
        return False
    x, y = point
    if not (0 <= x < curve.p and 0 <= y < curve.p):
        return False
    return (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0


def point_negate(point: Point, curve: Curve = SECP256K1) -> Point:
    """Return the additive inverse of a curve point in O(1) field operations.

    Infinity maps to itself; an off-curve finite point raises ``ValueError``.
    """
    if not point_on_curve(point, curve):
        raise ValueError("point is not on the curve")
    if point is None:
        return None
    return point[0], (-point[1]) % curve.p


def point_add_affine(left: Point, right: Point, curve: Curve = SECP256K1) -> Point:
    """Add two points with textbook affine chord-and-tangent formulas.

    Handles infinity, inverse points, and equal points; inputs must be valid
    curve points. Modular inversion dominates the O(1) group operation.
    Raises ``ValueError`` for off-curve points.
    """
    if not point_on_curve(left, curve) or not point_on_curve(right, curve):
        raise ValueError("point is not on the curve")
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % curve.p == 0:
        return None
    if left == right:
        return point_double_affine(left, curve)
    slope = (y2 - y1) * mod_inverse((x2 - x1) % curve.p, curve.p) % curve.p
    x3 = (slope * slope - x1 - x2) % curve.p
    y3 = (slope * (x1 - x3) - y1) % curve.p
    return x3, y3


def point_double_affine(point: Point, curve: Curve = SECP256K1) -> Point:
    """Double a point with the textbook affine tangent formula.

    Infinity and points with ``y = 0`` double to infinity. The operation
    costs O(1) field operations plus one modular inversion and raises
    ``ValueError`` for an off-curve input.
    """
    if not point_on_curve(point, curve):
        raise ValueError("point is not on the curve")
    if point is None or point[1] == 0:
        return None
    x, y = point
    slope = (3 * x * x + curve.a) * mod_inverse(2 * y % curve.p, curve.p)
    slope %= curve.p
    x3 = (slope * slope - 2 * x) % curve.p
    y3 = (slope * (x - x3) - y) % curve.p
    return x3, y3


def _to_jacobian(point: Point) -> JacobianPoint:
    """Convert a valid affine point to Jacobian coordinates in O(1) operations.

    Infinity maps to ``None``; valid finite curve points are a precondition.
    """
    return None if point is None else (point[0], point[1], 1)


def _from_jacobian(point: JacobianPoint, curve: Curve) -> Point:
    """Convert a valid Jacobian point to affine form using one field inverse.

    A zero projective z-coordinate maps to infinity. Valid Jacobian points
    are a precondition; conversion costs O(log(p)) field operations.
    """
    if point is None or point[2] % curve.p == 0:
        return None
    x, y, z = point
    inverse_z = mod_inverse(z, curve.p)
    inverse_z_squared = inverse_z * inverse_z % curve.p
    return (
        x * inverse_z_squared % curve.p,
        y * inverse_z_squared * inverse_z % curve.p,
    )


def _jacobian_double(point: JacobianPoint, curve: Curve) -> JacobianPoint:
    """Double a valid Jacobian point without inversion in O(1) field ops.

    Infinity and a zero y- or z-coordinate map to infinity; invalid curve
    parameters or coordinates are outside the helper's preconditions.
    """
    if point is None:
        return None
    x, y, z = point
    p = curve.p
    if y % p == 0 or z % p == 0:
        return None
    xx = x * x % p
    yy = y * y % p
    yyyy = yy * yy % p
    zz = z * z % p
    s = 2 * ((x + yy) * (x + yy) - xx - yyyy) % p
    m = (3 * xx + curve.a * zz * zz) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yyyy) % p
    z3 = ((y + z) * (y + z) - yy - zz) % p
    return x3, y3, z3


def _jacobian_add(
    left: JacobianPoint, right: JacobianPoint, curve: Curve
) -> JacobianPoint:
    """Add valid Jacobian points without inversion in O(1) field operations.

    Handles either identity, inverse points, and equal points. Valid
    Jacobian coordinates and curve parameters are preconditions.
    """
    if left is None:
        return right
    if right is None:
        return left
    p = curve.p
    x1, y1, z1 = left
    x2, y2, z2 = right
    z1_squared = z1 * z1 % p
    z2_squared = z2 * z2 % p
    u1 = x1 * z2_squared % p
    u2 = x2 * z1_squared % p
    s1 = y1 * z2_squared * z2 % p
    s2 = y2 * z1_squared * z1 % p
    if u1 == u2:
        return _jacobian_double(left, curve) if s1 == s2 else None
    h = (u2 - u1) % p
    i = (2 * h) * (2 * h) % p
    j = h * i % p
    r = 2 * (s2 - s1) % p
    v = u1 * i % p
    x3 = (r * r - j - 2 * v) % p
    y3 = (r * (v - x3) - 2 * s1 * j) % p
    z3 = ((z1 + z2) * (z1 + z2) - z1_squared - z2_squared) * h % p
    return x3, y3, z3


def point_add(
    left: tuple[int, int] | None, right: tuple[int, int] | None
) -> tuple[int, int] | None:
    """Add secp256k1 points using the affine reference implementation.

    This compatibility wrapper preserves the original two-argument API.
    Exceptional cases follow ``point_add_affine``; complexity is O(1) field
    operations plus one modular inverse.
    """
    return point_add_affine(left, right, SECP256K1)


def point_double(point: tuple[int, int] | None) -> tuple[int, int] | None:
    """Double a secp256k1 point using the affine reference implementation.

    This compatibility wrapper preserves the original one-argument API;
    complexity is O(1) field operations plus one modular inverse.
    """
    return point_double_affine(point, SECP256K1)


def scalar_multiply_affine(scalar: int, point: Point, curve: Curve = SECP256K1) -> Point:
    """Multiply a point by an integer using affine double-and-add.

    Negative scalars are handled by point negation; zero yields infinity.
    The scalar is not reduced modulo ``curve.n`` because arbitrary input
    points need not have that order. Complexity is O(log(|scalar|)) group
    operations, each using a field inversion. Invalid scalars or points
    raise ``ValueError``.
    """
    if not isinstance(scalar, int):
        raise ValueError("scalar must be an integer")
    if not point_on_curve(point, curve):
        raise ValueError("point is not on the curve")
    if scalar < 0:
        return scalar_multiply_affine(-scalar, point_negate(point, curve), curve)
    result: Point = None
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add_affine(result, addend, curve)
        addend = point_double_affine(addend, curve)
        scalar >>= 1
    return result


def scalar_multiply_curve(scalar: int, point: Point, curve: Curve = SECP256K1) -> Point:
    """Multiply a point using Jacobian double-and-add and one final inversion.

    Negative scalars are handled by negation, zero returns infinity, and the
    scalar is deliberately not reduced modulo ``curve.n`` unless callers
    establish that the specific point has order ``n``. Complexity is
    O(log(|scalar|)) group operations and one affine-conversion inversion.
    Invalid scalars or points raise ``ValueError``.
    """
    if not isinstance(scalar, int):
        raise ValueError("scalar must be an integer")
    if not point_on_curve(point, curve):
        raise ValueError("point is not on the curve")
    if scalar < 0:
        return point_negate(scalar_multiply_curve(-scalar, point, curve), curve)
    result: JacobianPoint = None
    addend = _to_jacobian(point)
    while scalar:
        if scalar & 1:
            result = _jacobian_add(result, addend, curve)
        addend = _jacobian_double(addend, curve)
        scalar >>= 1
    return _from_jacobian(result, curve)


def scalar_multiply_simultaneous(
    first_scalar: int,
    first_point: Point,
    second_scalar: int,
    second_point: Point,
    curve: Curve = SECP256K1,
) -> Point:
    """Compute ``first_scalar*first_point + second_scalar*second_point`` by Shamir.

    The joint binary scan shares doublings and precomputes the sum of the
    input points. Scalars may be negative and are not reduced modulo the
    subgroup order. Complexity is O(max(log|u|, log|v|)) Jacobian group
    operations and one final inversion; invalid inputs raise ``ValueError``.
    """
    if not isinstance(first_scalar, int) or not isinstance(second_scalar, int):
        raise ValueError("scalars must be integers")
    if not point_on_curve(first_point, curve) or not point_on_curve(second_point, curve):
        raise ValueError("point is not on the curve")
    if first_scalar < 0:
        first_scalar = -first_scalar
        first_point = point_negate(first_point, curve)
    if second_scalar < 0:
        second_scalar = -second_scalar
        second_point = point_negate(second_point, curve)
    both = point_add_affine(first_point, second_point, curve)
    table = (
        None,
        _to_jacobian(second_point),
        _to_jacobian(first_point),
        _to_jacobian(both),
    )
    result: JacobianPoint = None
    for bit_index in range(max(first_scalar.bit_length(), second_scalar.bit_length()) - 1, -1, -1):
        result = _jacobian_double(result, curve)
        digit = ((first_scalar >> bit_index) & 1) * 2 + ((second_scalar >> bit_index) & 1)
        if digit:
            result = _jacobian_add(result, table[digit], curve)
    return _from_jacobian(result, curve)


def scalar_multiply(
    scalar: int, point: tuple[int, int] | None
) -> tuple[int, int] | None:
    """Multiply a secp256k1 point using the Jacobian implementation.

    This compatibility wrapper preserves the original two-argument API.
    It does not reduce ``scalar`` modulo the base-point order. Complexity is
    O(log(|scalar|)) group operations and one final inversion.
    """
    return scalar_multiply_curve(scalar, point, SECP256K1)


def encode_point(point: Point, curve: Curve = SECP256K1) -> bytes:
    """Encode a finite point as a 33-byte compressed SEC 1 public key.

    Prefix 0x02/0x03 records the y-coordinate parity. The identity and
    off-curve points are rejected with ``ValueError``. Encoding costs O(1)
    operations on fixed-width integers.
    """
    if point is None:
        raise ValueError("the point at infinity cannot be encoded")
    if not point_on_curve(point, curve):
        raise ValueError("point is not on the curve")
    x, y = point
    prefix = 2 + (y & 1)
    return bytes((prefix,)) + x.to_bytes(32, "big")


def decode_point(encoded: bytes, curve: Curve = SECP256K1) -> tuple[int, int]:
    """Decode and validate a 33-byte compressed SEC 1 point.

    Rejects invalid types/lengths/prefixes, x-coordinates outside the field,
    non-residues, and the identity encoding. Modular square root costs
    O(log(p)) field multiplications. Malformed encodings raise ``ValueError``.
    """
    if not isinstance(encoded, bytes):
        raise ValueError("encoded point must be bytes")
    if len(encoded) != 33:
        raise ValueError("compressed point must be exactly 33 bytes")
    if encoded[0] not in (2, 3):
        raise ValueError("invalid compressed point prefix")
    x = int.from_bytes(encoded[1:], "big")
    if x >= curve.p:
        raise ValueError("x-coordinate is outside the field")
    rhs = (x * x * x + curve.a * x + curve.b) % curve.p
    try:
        y = mod_sqrt(rhs, curve.p)
    except ValueError as error:
        raise ValueError("compressed point does not encode a curve point") from error
    if (y & 1) != (encoded[0] & 1):
        y = curve.p - y
    point = (x, y)
    if not point_on_curve(point, curve):
        raise ValueError("compressed point does not encode a curve point")
    return point


def decompress_point(encoded: bytes) -> tuple[int, int]:
    """Decode a compressed secp256k1 SEC 1 point, preserving the original API.

    Invalid encodings raise ``ValueError``; decoding uses one modular square
    root and one on-curve check.
    """
    return decode_point(encoded, SECP256K1)
