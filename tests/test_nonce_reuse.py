"""Tests for the ECDSA nonce-reuse laboratory demonstration (T4.3)."""

import pytest

from attacks.nonce_reuse import (
    demo,
    recover_from_signatures,
    recover_nonce,
    recover_private_key,
)
from crypto.ecdsa_scheme import (
    CURVE,
    decode_signature,
    keygen,
    message_to_int,
    sign,
    verify,
)

LAB_NONCE = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF % CURVE.n
MSG1, MSG2 = b"lab message one", b"lab message two"


def _lab_signatures(low_s: bool) -> tuple[bytes, bytes, bytes, bytes]:
    secret, public = keygen(b"test-lab-key")
    return (
        secret,
        public,
        sign(MSG1, secret, k=LAB_NONCE, low_s=low_s),
        sign(MSG2, secret, k=LAB_NONCE, low_s=low_s),
    )


def test_reused_nonce_gives_identical_r() -> None:
    """Both signatures share r because r depends only on k."""
    _, _, sig1, sig2 = _lab_signatures(low_s=False)
    assert decode_signature(sig1)[0] == decode_signature(sig2)[0]


def test_recovers_nonce_and_private_key() -> None:
    """The two equations of the attack return the real k and the real d."""
    secret, _, sig1, sig2 = _lab_signatures(low_s=False)
    (r, s1), (_, s2) = decode_signature(sig1), decode_signature(sig2)
    z1, z2 = message_to_int(MSG1), message_to_int(MSG2)
    assert recover_nonce(r, s1, s2, z1, z2, CURVE.n) == LAB_NONCE
    assert recover_private_key(r, s1, s2, z1, z2, CURVE.n).to_bytes(32, "big") == secret


@pytest.mark.parametrize("low_s", [False, True])
def test_recovery_from_encoded_signatures_matches_public_key(low_s: bool) -> None:
    """The wrapper works with and without low-s normalisation and checks the public key."""
    secret, public, sig1, sig2 = _lab_signatures(low_s)
    recovered = recover_from_signatures(MSG1, sig1, MSG2, sig2, public)
    assert recovered == secret


def test_recovered_key_forges_a_valid_signature() -> None:
    """The recovered key signs a new message that verifies under the original public key."""
    _, public, sig1, sig2 = _lab_signatures(low_s=True)
    recovered = recover_from_signatures(MSG1, sig1, MSG2, sig2, public)
    assert recovered is not None
    assert verify(b"new message", sign(b"new message", recovered), public)


def test_rfc6979_nonces_are_not_vulnerable() -> None:
    """Deterministic nonces differ per message, so the attack finds nothing."""
    secret, public = keygen(b"test-lab-key")
    sig1, sig2 = sign(MSG1, secret), sign(MSG2, secret)
    assert decode_signature(sig1)[0] != decode_signature(sig2)[0]
    assert recover_from_signatures(MSG1, sig1, MSG2, sig2, public) is None


def test_same_message_twice_is_not_exploitable() -> None:
    """Identical messages give identical signatures and no new equation."""
    secret, public = keygen(b"test-lab-key")
    sig = sign(MSG1, secret, k=LAB_NONCE, low_s=False)
    assert recover_from_signatures(MSG1, sig, MSG1, sig, public) is None
    with pytest.raises(ValueError):
        recover_nonce(1, 5, 5, 7, 7, CURVE.n)


def test_demo_runs_and_reports_success(capsys: pytest.CaptureFixture[str]) -> None:
    """The demo prints every step and ends with a verifying forged signature."""
    demo()
    output = capsys.readouterr().out
    assert "LABORATORY DEMO" in output
    assert output.count("True") == 5
    assert "False" not in output
