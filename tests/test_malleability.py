"""Tests for the ECDSA signature malleability demonstration (T4.4)."""

import pytest

from attacks.malleability import (
    demo,
    is_low_s,
    malleate_encoded,
    malleate_signature,
)
from crypto.ecdsa_scheme import CURVE, decode_signature, keygen, sign, verify

MESSAGE = b"lab message for malleability"


@pytest.fixture
def lab() -> tuple[bytes, bytes, bytes, bytes]:
    """Return a lab public key, message signature (low s), and its mauled twin."""
    secret, public = keygen(b"test-malleability-key")
    original = sign(MESSAGE, secret, low_s=True)
    return secret, public, original, malleate_encoded(original)


def test_malleate_signature_arithmetic() -> None:
    """The construction is (r, n-s), involutive, and flips low/high."""
    r, s = 12345, 67890
    assert malleate_signature(r, s, CURVE.n) == (r, CURVE.n - s)
    assert malleate_signature(*malleate_signature(r, s, CURVE.n), CURVE.n) == (r, s)
    assert is_low_s(s, CURVE.n) and not is_low_s(CURVE.n - s, CURVE.n)


@pytest.mark.parametrize("bad", [(0, 5), (5, 0), (CURVE.n, 5), (5, CURVE.n)])
def test_malleate_rejects_out_of_range(bad: tuple[int, int]) -> None:
    """Values outside [1, n-1] are refused."""
    with pytest.raises(ValueError):
        malleate_signature(*bad, CURVE.n)


def test_twin_has_same_r_and_complementary_s(lab: tuple) -> None:
    """The twin shares r, differs in bytes, and its s is the other half."""
    _, _, original, mauled = lab
    (r1, s1), (r2, s2) = decode_signature(original), decode_signature(mauled)
    assert r1 == r2 and s1 + s2 == CURVE.n
    assert original != mauled
    assert is_low_s(s1, CURVE.n) and not is_low_s(s2, CURVE.n)


def test_both_accepted_without_low_s_enforcement(lab: tuple) -> None:
    """Without the low-s rule both signatures verify for the same message."""
    _, public, original, mauled = lab
    assert verify(MESSAGE, original, public, require_low_s=False)
    assert verify(MESSAGE, mauled, public, require_low_s=False)


def test_mauled_rejected_with_low_s_enforcement(lab: tuple) -> None:
    """With require_low_s the original is accepted and the twin is rejected."""
    _, public, original, mauled = lab
    assert verify(MESSAGE, original, public, require_low_s=True)
    assert not verify(MESSAGE, mauled, public, require_low_s=True)


def test_default_verify_enforces_low_s(lab: tuple) -> None:
    """The architecture default is require_low_s=True."""
    _, public, original, mauled = lab
    assert verify(MESSAGE, original, public)
    assert not verify(MESSAGE, mauled, public)


def test_malleation_does_not_help_forge_other_messages(lab: tuple) -> None:
    """The twin is valid only for the original message and only under the same key."""
    _, public, _, mauled = lab
    assert not verify(b"another message", mauled, public, require_low_s=False)
    _, other_public = keygen(b"someone else")
    assert not verify(MESSAGE, mauled, other_public, require_low_s=False)


def test_high_s_signature_from_signer_is_also_a_twin() -> None:
    """A signer run with low_s=False can emit high s; normalising it gives the low twin."""
    secret, public = keygen(b"test-malleability-key")
    raw = sign(MESSAGE, secret, low_s=False)
    low = sign(MESSAGE, secret, low_s=True)
    assert raw in (low, malleate_encoded(low))
    assert verify(MESSAGE, raw, public, require_low_s=False)


def test_demo_output(capsys: pytest.CaptureFixture[str]) -> None:
    """The demo prints the comparison table with the expected acceptance pattern."""
    demo()
    lines = capsys.readouterr().out.splitlines()
    relaxed = next(line for line in lines if "require_low_s=False" in line)
    assert relaxed.split()[-2:] == ["True", "True"]
    strict = next(line for line in lines if "require_low_s=True" in line)
    assert strict.split()[-2:] == ["True", "False"]
    assert any("signature bytes identical: False" in line for line in lines)
