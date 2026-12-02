"""Stubs for Ed25519 arithmetic and point encodings (RFC 8032, section 5.1)."""


def point_add(left: tuple[int, int], right: tuple[int, int]) -> tuple[int, int]:
    """Implement complete twisted-Edwards addition for Ed25519 (RFC 8032, section 5.1.4)."""
    raise NotImplementedError


def scalar_multiply(scalar: int, point: tuple[int, int]) -> tuple[int, int]:
    """Implement Ed25519 scalar multiplication using point addition (RFC 8032, section 5.1.4)."""
    raise NotImplementedError


def encode_point(point: tuple[int, int]) -> bytes:
    """Implement the 32-byte little-endian Ed25519 point encoding (RFC 8032, section 5.1.2)."""
    raise NotImplementedError


def decode_point(encoded: bytes) -> tuple[int, int]:
    """Implement and validate Ed25519 point decoding (RFC 8032, section 5.1.3)."""
    raise NotImplementedError
