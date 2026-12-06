"""ECDSA signature malleability: a controlled laboratory demonstration.

Why (r, s) and (r, n - s) are both valid (u1 = z/s, u2 = r/s, Q = d G):

    s' = -s mod n   =>   u1' = -u1, u2' = -u2
    u1' G + u2' Q = -(u1 G + u2 Q)

A point and its negative share the same x-coordinate, so the recomputed r is unchanged and
verification accepts both signatures. The attacker needs no key and cannot sign new messages;
the only effect is a second valid signature for the same message.
"""

from __future__ import annotations

from crypto.ecdsa_scheme import (
    CURVE,
    decode_signature,
    encode_signature,
    keygen,
    sign,
    verify,
)


def malleate_signature(r: int, s: int, order: int) -> tuple[int, int]:
    """Return the equivalent ECDSA signature (r, order - s).

    The inputs must satisfy 1 <= r, s < order; otherwise ValueError is raised. Applying the
    function twice returns the original pair.
    """
    if not (1 <= r < order and 1 <= s < order):
        raise ValueError("r and s must be in [1, order-1]")
    return r, order - s


def is_low_s(s: int, order: int) -> bool:
    """Return True when s is in the lower half [1, order // 2] of the range."""
    return 1 <= s <= order // 2


def malleate_encoded(signature: bytes) -> bytes:
    """Return the 64-byte r || s signature with s replaced by n - s."""
    r, s = decode_signature(signature)
    return encode_signature(*malleate_signature(r, s, CURVE.n))


def demo() -> None:
    """Compare acceptance of (r, s) and (r, n-s) with and without low-s enforcement."""
    secret, public = keygen(b"armo-lab-malleability-key")
    message = b"lab message for malleability"
    original = sign(message, secret, low_s=True)
    mauled = malleate_encoded(original)
    r, s = decode_signature(original)
    r2, s2 = decode_signature(mauled)

    print("LABORATORY DEMO: ECDSA signature malleability (own lab key, not a real system)")
    print(f"original: s is low = {is_low_s(s, CURVE.n)}")
    print(f"mauled:   s' = n - s, same r = {r == r2}, s is low = {is_low_s(s2, CURVE.n)}")
    print(f"s + s' == n: {s + s2 == CURVE.n}")
    print("                              original  mauled")
    for flag in (False, True):
        original_ok = verify(message, original, public, require_low_s=flag)
        mauled_ok = verify(message, mauled, public, require_low_s=flag)
        print(f"verify(require_low_s={flag!s:5}):   {original_ok!s:8}  {mauled_ok}")
    print(f"signature bytes identical: {original == mauled}")


if __name__ == "__main__":
    demo()
