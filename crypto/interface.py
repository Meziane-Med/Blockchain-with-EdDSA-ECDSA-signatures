"""Shared callable contract for signature scheme modules."""

from typing import Protocol


class Scheme(Protocol):
    """Module-level interface required of each registered signature scheme."""

    SCHEME_NAME: str
    PUBLIC_KEY_SIZE: int
    SIGNATURE_SIZE: int

    def keygen(self, seed: bytes | None = None) -> tuple[bytes, bytes]:
        """Return a private and public key pair."""
        ...

    def sign(self, msg: bytes, sk: bytes, **opts: object) -> bytes:
        """Sign a message with an optional scheme-specific configuration."""
        ...

    def verify(
        self, msg: bytes, sig: bytes, pk: bytes, **opts: object
    ) -> bool:
        """Verify a signature and return False for malformed input."""
        ...
