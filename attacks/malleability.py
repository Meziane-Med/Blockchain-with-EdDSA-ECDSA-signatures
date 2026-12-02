"""ECDSA signature malleability demonstration stub."""


def malleate_signature(r: int, s: int, order: int) -> tuple[int, int]:
    """Return the equivalent ECDSA signature with s replaced by order minus s."""
    raise NotImplementedError


def demo() -> None:
    """Compare acceptance of (r, s) and (r, n-s) with and without low-s enforcement."""
    raise NotImplementedError
