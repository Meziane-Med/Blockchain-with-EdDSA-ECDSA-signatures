"""INSECURE DEVELOPMENT-ONLY SCHEME. Never use this scheme for security or production."""

import hashlib
import hmac
import secrets

SCHEME_NAME = "dummy"
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 32


def keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Return a development key pair, using randomness unless a seed is provided."""
    secret = seed if seed is not None else secrets.token_bytes(PUBLIC_KEY_SIZE)
    if len(secret) != PUBLIC_KEY_SIZE:
        raise ValueError("dummy key must be 32 bytes")
    return secret, secret


def sign(msg: bytes, sk: bytes, **opts: object) -> bytes:
    """Create an HMAC-SHA256 tag; this exposes the signing key as the public key."""
    del opts
    if len(sk) != PUBLIC_KEY_SIZE:
        raise ValueError("dummy key must be 32 bytes")
    return hmac.new(sk, msg, hashlib.sha256).digest()


def verify(msg: bytes, sig: bytes, pk: bytes, **opts: object) -> bool:
    """Check a development-only HMAC tag and return False for malformed inputs."""
    del opts
    if len(pk) != PUBLIC_KEY_SIZE or len(sig) != SIGNATURE_SIZE:
        return False
    return hmac.compare_digest(sign(msg, pk), sig)
