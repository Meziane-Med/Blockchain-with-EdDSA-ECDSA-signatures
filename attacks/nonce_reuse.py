"""ECDSA nonce-reuse key recovery: a controlled laboratory demonstration.

Only laboratory keys generated here are used. Nothing in this module touches a real key,
a real blockchain, or any external system.

Mathematics (all arithmetic modulo the group order n, d = private key, k = nonce):

    s1 = k^-1 (z1 + r d)        s2 = k^-1 (z2 + r d)        (same k, hence the same r)
    s1 - s2 = k^-1 (z1 - z2)    =>    k = (z1 - z2) / (s1 - s2)
    s1 k = z1 + r d             =>    d = (s1 k - z1) / r
"""

from __future__ import annotations

import hashlib

from crypto.ecdsa_scheme import (
    CURVE,
    decode_signature,
    keygen,
    message_to_int,
    public_key_from_secret,
    sign,
    verify,
)
from crypto.modmath import mod_inverse


def recover_nonce(r: int, s1: int, s2: int, z1: int, z2: int, order: int) -> int:
    """Return k = (z1 - z2) / (s1 - s2) mod order for two signatures sharing r.

    Raises ValueError when the denominator or numerator vanishes, which happens when the
    two messages hash to the same value or when s1 equals s2.
    """
    del r  # r only identifies the shared nonce; it is not needed to solve for k.
    denominator = (s1 - s2) % order
    if denominator == 0 or (z1 - z2) % order == 0:
        raise ValueError("signatures must differ: need z1 != z2 and s1 != s2")
    return (z1 - z2) * mod_inverse(denominator, order) % order


def recover_private_key(
    r: int, s1: int, s2: int, z1: int, z2: int, order: int
) -> int:
    """Recover d from two signatures (r, s1) and (r, s2) that reuse one nonce.

    Inputs are the shared r, the two s values, the two hashed-message integers z1 and z2,
    and the group order. Cost is two modular inversions.
    """
    if not 1 <= r < order:
        raise ValueError("r must be in [1, order-1]")
    nonce = recover_nonce(r, s1, s2, z1, z2, order)
    return (s1 * nonce - z1) * mod_inverse(r, order) % order


def recover_from_signatures(
    msg1: bytes, sig1: bytes, msg2: bytes, sig2: bytes, public_key: bytes
) -> bytes | None:
    """Recover a secret key from two 64-byte signatures, or return None if none fits.

    Low-s normalisation may have replaced s by n - s, so all four sign combinations are
    tried. A candidate is accepted only if it reproduces the given public key, which is
    also what makes a wrong guess impossible to mistake for a success.
    """
    order = CURVE.n
    r1, s1 = decode_signature(sig1)
    r2, s2 = decode_signature(sig2)
    if r1 != r2:
        return None
    z1, z2 = message_to_int(msg1), message_to_int(msg2)
    for first in (s1, order - s1):
        for second in (s2, order - s2):
            try:
                candidate = recover_private_key(r1, first, second, z1, z2, order)
            except ValueError:
                continue
            if not 1 <= candidate < order:
                continue
            secret = candidate.to_bytes(32, "big")
            if public_key_from_secret(secret) == public_key:
                return secret
    return None


def demo() -> None:
    """Demonstrate that reusing one ECDSA nonce can reveal the signing key."""
    order = CURVE.n
    secret, public = keygen(b"armo-lab-nonce-reuse-key")
    nonce = int.from_bytes(hashlib.sha256(b"armo-lab-fixed-nonce").digest(), "big") % (
        order - 1
    ) + 1
    msg1, msg2 = b"lab message one", b"lab message two"

    print("LABORATORY DEMO: ECDSA nonce reuse (own lab key, not a real system)")
    sig1 = sign(msg1, secret, k=nonce, low_s=False)
    sig2 = sign(msg2, secret, k=nonce, low_s=False)
    r1, s1 = decode_signature(sig1)
    r2, s2 = decode_signature(sig2)
    print(f"1. Same k used twice, so r1 == r2: {r1 == r2}")
    print(f"   r  = {r1:064x}")
    print(f"   s1 = {s1:064x}")
    print(f"   s2 = {s2:064x}")
    z1, z2 = message_to_int(msg1), message_to_int(msg2)
    recovered_nonce = recover_nonce(r1, s1, s2, z1, z2, order)
    print("2. k = (z1 - z2) / (s1 - s2) mod n")
    print(f"   recovered k equals the secret nonce: {recovered_nonce == nonce}")
    recovered = recover_private_key(r1, s1, s2, z1, z2, order)
    print("3. d = (s1 k - z1) / r mod n")
    print(f"   recovered d equals lab private key: {recovered.to_bytes(32, 'big') == secret}")
    print(
        "4. recovered key reproduces the public key: "
        f"{public_key_from_secret(recovered.to_bytes(32, 'big')) == public}"
    )
    forged = sign(b"forged by attacker", recovered.to_bytes(32, "big"))
    accepted = verify(b"forged by attacker", forged, public)
    print(f"5. signature made with the recovered key verifies: {accepted}")


if __name__ == "__main__":
    demo()
