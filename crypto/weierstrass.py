"""Stubs for secp256k1 point operations (SEC 2, section 2.4.1)."""


def point_add(
    left: tuple[int, int] | None, right: tuple[int, int] | None
) -> tuple[int, int] | None:
    """Implement secp256k1 point addition, including the point at infinity.

    Follow SEC 2, section 2.4.1.
    """
    raise NotImplementedError


def point_double(point: tuple[int, int] | None) -> tuple[int, int] | None:
    """Implement secp256k1 point doubling, including the point at infinity.

    Follow SEC 2, section 2.4.1.
    """
    raise NotImplementedError


def scalar_multiply(scalar: int, point: tuple[int, int] | None) -> tuple[int, int] | None:
    """Implement double-and-add scalar multiplication over secp256k1 (SEC 2, section 2.4.1)."""
    raise NotImplementedError


def decompress_point(encoded: bytes) -> tuple[int, int]:
    """Implement compressed secp256k1 point decompression (SEC 2, section 2.4.1)."""
    raise NotImplementedError
