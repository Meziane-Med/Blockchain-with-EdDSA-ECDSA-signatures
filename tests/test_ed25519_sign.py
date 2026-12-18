"""Ed25519 sign/verify tests. Vectors copied from RFC 8032, section 7.1 (TEST 1-3)."""

import pytest

from crypto.edwards import IDENTITY, decode_point, encode_point, l, point_add, scalar_multiply
from crypto.eddsa_scheme import keygen, sign, verify

# (secret key, public key, message, signature) -- RFC 8032 section 7.1
RFC_VECTORS = [
    (  # TEST 1
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (  # TEST 2
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (  # TEST 3
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


@pytest.mark.parametrize("sk,pk,msg,sig", RFC_VECTORS)
def test_rfc8032_vectors(sk, pk, msg, sig):
    sk, pk, msg, sig = map(bytes.fromhex, (sk, pk, msg, sig))
    assert keygen(sk) == (sk, pk)
    assert sign(msg, sk) == sig
    assert verify(msg, sig, pk)


def test_roundtrip_and_determinism():
    sk, pk = keygen()
    sig = sign(b"hello", sk)
    assert len(sig) == 64 and verify(b"hello", sig, pk)
    assert sign(b"hello", sk) == sig  # deterministic nonce


def test_rejects_tampering():
    sk, pk = keygen(bytes(range(32)))
    sig = sign(b"msg", sk)
    assert not verify(b"other", sig, pk)
    assert not verify(b"msg", bytes([sig[0] ^ 1]) + sig[1:], pk)
    assert not verify(b"msg", sig[:-1] + bytes([sig[-1] ^ 0x10]), pk)
    assert not verify(b"msg", sig, keygen(bytes(32))[1])
    assert not verify(b"msg", sig[:63], pk)
    assert not verify(b"msg", sig, pk[:31])


def test_rejects_s_plus_l_malleability():
    sk, pk = keygen(bytes(range(32)))
    sig = sign(b"msg", sk)
    s = int.from_bytes(sig[32:], "little")
    assert s + l < 2**256
    forged = sig[:32] + (s + l).to_bytes(32, "little")
    assert not verify(b"msg", forged, pk)


def _torsion_points():
    """All 8 points of the small-order subgroup, found as [l]P for arbitrary curve points P.

    Points decoded from arbitrary y values usually have a torsion component;
    multiplying by l kills the prime-order part and leaves only that component.
    """
    found = {IDENTITY}
    for y in range(2, 60):
        try:
            p_any = decode_point(y.to_bytes(32, "little"))
        except ValueError:
            continue
        found.add(scalar_multiply(l, p_any))
    changed = True
    while changed:
        changed = False
        for a in list(found):
            for b in list(found):
                c = point_add(a, b)
                if c not in found:
                    found.add(c)
                    changed = True
    return found


def test_rejects_every_small_order_public_key():
    torsion = _torsion_points()
    assert len(torsion) == 8
    sig = encode_point(IDENTITY) + (0).to_bytes(32, "little")
    for t in torsion:
        assert not verify(b"anything", sig, encode_point(t))


def test_s_boundary():
    sk, pk = keygen(bytes(range(32)))
    sig = sign(b"msg", sk)
    s = int.from_bytes(sig[32:], "little")
    assert verify(b"msg", sig, pk) and s < l
    assert not verify(b"msg", sig[:32] + l.to_bytes(32, "little"), pk)  # S == l
    assert not verify(b"msg", sig[:32] + (2**256 - 1).to_bytes(32, "little"), pk)
