"""Differential tests: project Ed25519 vs pyca/cryptography (and PyNaCl if installed)."""

import os
import random

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from nacl.signing import SigningKey

from crypto import eddsa_scheme
from crypto.edwards import l

RNG = random.Random(8032)
CASES = [
    (RNG.randbytes(32), RNG.randbytes(RNG.choice([0, 1, 31, 64, 200, 1025])))
    for _ in range(40)
]


def _ref_public(seed: bytes) -> bytes:
    return (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def _ref_accepts(pk: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


@pytest.mark.parametrize("seed,msg", CASES)
def test_keygen_sign_match_reference(seed, msg):
    _, pk = eddsa_scheme.keygen(seed)
    assert pk == _ref_public(seed)
    sig = eddsa_scheme.sign(msg, seed)
    assert sig == Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


@pytest.mark.parametrize("seed,msg", CASES)
def test_cross_verification(seed, msg):
    """Each side verifies the other's signatures."""
    pk = _ref_public(seed)
    ref_sig = Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    assert eddsa_scheme.verify(msg, ref_sig, pk)
    assert _ref_accepts(pk, eddsa_scheme.sign(msg, seed), msg)


@pytest.mark.parametrize("seed,msg", CASES[:15])
def test_corrupted_inputs_agree_with_reference(seed, msg):
    """Bit flips in sig/msg are rejected by both implementations."""
    pk = _ref_public(seed)
    sig = eddsa_scheme.sign(msg, seed)
    for i in (0, 31, 32, 63):
        bad = bytearray(sig)
        bad[i] ^= 0x01
        assert (
            eddsa_scheme.verify(msg, bytes(bad), pk)
            == _ref_accepts(pk, bytes(bad), msg)
            is False
        )
    assert not eddsa_scheme.verify(msg + b"x", sig, pk)
    assert not _ref_accepts(pk, sig, msg + b"x")


def test_s_plus_l_rejected_by_both():
    seed, msg = os.urandom(32), b"malleability"
    pk = _ref_public(seed)
    sig = eddsa_scheme.sign(msg, seed)
    s = int.from_bytes(sig[32:], "little")
    forged = sig[:32] + (s + l).to_bytes(32, "little")
    assert not eddsa_scheme.verify(msg, forged, pk)
    assert not _ref_accepts(pk, forged, msg)


def test_pynacl_agrees():
    for seed, msg in CASES[:10]:
        key = SigningKey(seed)
        assert bytes(key.verify_key) == eddsa_scheme.keygen(seed)[1]
        assert key.sign(msg).signature == eddsa_scheme.sign(msg, seed)
