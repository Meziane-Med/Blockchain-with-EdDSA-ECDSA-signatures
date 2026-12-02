"""ECDSA scheme contract; algorithm implementation belongs to member 1."""

SCHEME_NAME = "ecdsa"
PUBLIC_KEY_SIZE = 33
SIGNATURE_SIZE = 64


def keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Implement secp256k1 ECDSA key generation (SEC 2, section 2.4.1).

    RFC 6979 section 3.2 applies to deterministic signing nonces.
    """
    raise NotImplementedError


def sign(msg: bytes, sk: bytes, **opts: object) -> bytes:
    """Implement ECDSA signing per FIPS 186-5 with SHA-256 once and optional k/low-s.

    Use RFC 6979 section 3.2 for deterministic nonce generation; it does not
    specify the ECDSA signing operation itself.
    """
    raise NotImplementedError


def verify(msg: bytes, sig: bytes, pk: bytes, **opts: object) -> bool:
    """Implement ECDSA verification per FIPS 186-5 and optional low-s enforcement.

    No RFC defines ECDSA verification; RFC 6979 section 3 concerns nonce
    generation only.
    """
    raise NotImplementedError
