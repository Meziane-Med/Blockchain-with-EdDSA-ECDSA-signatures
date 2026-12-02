"""ECDSA nonce-reuse attack demonstration stub."""


def recover_private_key(
    r: int, s1: int, s2: int, z1: int, z2: int, order: int
) -> int:
    """Recover an ECDSA private key from two signatures that reuse the same nonce."""
    raise NotImplementedError


def demo() -> None:
    """Demonstrate that reusing one ECDSA nonce can reveal the signing key."""
    raise NotImplementedError
