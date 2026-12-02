"""Ed25519 scheme contract; algorithm implementation belongs to member 2."""

SCHEME_NAME = "eddsa"
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64


def keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Implement Ed25519 key derivation from a 32-byte seed (RFC 8032, section 5.1.5)."""
    raise NotImplementedError


def sign(msg: bytes, sk: bytes, **opts: object) -> bytes:
    """Implement Ed25519 signing, SHA-512, and scalar clamping.

    Follow RFC 8032, section 5.1.6.
    """
    raise NotImplementedError


def verify(msg: bytes, sig: bytes, pk: bytes, **opts: object) -> bool:
    """Implement Ed25519 verification with encoded-point and scalar checks.

    Follow RFC 8032, section 5.1.7.
    """
    raise NotImplementedError
