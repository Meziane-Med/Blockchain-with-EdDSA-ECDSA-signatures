"""Tests for member 1 ECDSA implementation and RFC 6979 behavior."""

import hashlib
import json
import random
from pathlib import Path

import pytest
from ecdsa import BadSignatureError, SECP256k1, SigningKey, util

from crypto.ecdsa_scheme import (
    CURVE,
    _rfc6979_nonce_candidates,
    _sign,
    decode_signature,
    encode_signature,
    keygen,
    message_to_int,
    public_key_from_secret,
    sign,
    verify,
)
from crypto.weierstrass import NIST_P256, encode_point, scalar_multiply_curve


def _raw_signature(r: int, s: int) -> bytes:
    """Build raw fixed-width signature data, including intentionally invalid values."""
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _off_curve_key() -> bytes:
    """Return a correctly sized compressed SEC1 encoding of a non-point."""
    for x in range(CURVE.p):
        rhs = (x**3 + CURVE.a * x + CURVE.b) % CURVE.p
        if rhs and pow(rhs, (CURVE.p - 1) // 2, CURVE.p) == CURVE.p - 1:
            return b"\x02" + x.to_bytes(32, "big")
    raise AssertionError("no non-residue x-coordinate found")


def test_keygen_seed_and_public_key_match_reference() -> None:
    """Seeded key generation is repeatable and public keys match ecdsa."""
    first_sk, first_pk = keygen(b"reproducible member 1 seed")
    second_sk, second_pk = keygen(b"reproducible member 1 seed")
    assert first_sk == second_sk
    assert first_pk == second_pk
    for secret in (1, 2, CURVE.n - 1, int.from_bytes(first_sk, "big")):
        secret_bytes = secret.to_bytes(32, "big")
        key = SigningKey.from_string(
            secret_bytes, curve=SECP256k1, hashfunc=hashlib.sha256
        )
        assert public_key_from_secret(secret_bytes) == key.verifying_key.to_string(
            encoding="compressed"
        )
    random_source = random.Random(2025)
    for _ in range(24):
        secret = random_source.randrange(1, CURVE.n)
        secret_bytes = secret.to_bytes(32, "big")
        reference = SigningKey.from_secret_exponent(
            secret, curve=SECP256k1, hashfunc=hashlib.sha256
        )
        assert public_key_from_secret(secret_bytes) == reference.verifying_key.to_string(
            encoding="compressed"
        )


def test_keygen_and_secret_key_validation() -> None:
    """Random key generation and invalid secrets follow the documented contract."""
    secret, public = keygen()
    assert 1 <= int.from_bytes(secret, "big") < CURVE.n
    assert len(public) == 33
    for bad_seed in ("text", bytearray(b"seed")):
        with pytest.raises(ValueError):
            keygen(bad_seed)  # type: ignore[arg-type]
    for bad_secret in (b"", bytes(32), CURVE.n.to_bytes(32, "big"), "not-bytes"):
        with pytest.raises(ValueError):
            public_key_from_secret(bad_secret)  # type: ignore[arg-type]


def test_signature_round_trip_tampering_and_wrong_key() -> None:
    """Signatures verify only for the message and public key they bind."""
    secret, public = keygen(b"round-trip key")
    other_secret, other_public = keygen(b"another key")
    signature = sign(b"transaction", secret)
    assert len(signature) == 64
    assert verify(b"transaction", signature, public)
    assert not verify(b"tampered transaction", signature, public)
    assert not verify(b"transaction", signature, other_public)
    assert not verify(b"transaction", sign(b"transaction", other_secret), public)


def test_signature_determinism_and_message_separation() -> None:
    """RFC 6979 repeats for the same input but changes nonce across messages."""
    secret = (7).to_bytes(32, "big")
    first_message = b"first"
    second_message = b"second"
    first = sign(first_message, secret)
    assert first == sign(first_message, secret)
    second = sign(second_message, secret)
    assert first != second
    first_nonce = next(
        _rfc6979_nonce_candidates(
            7, hashlib.sha256(first_message).digest(), CURVE, "sha256"
        )
    )
    second_nonce = next(
        _rfc6979_nonce_candidates(
            7, hashlib.sha256(second_message).digest(), CURVE, "sha256"
        )
    )
    assert first_nonce != second_nonce


def test_rfc6979_appendix_a_2_5_vectors() -> None:
    """P-256 RFC vectors match key derivation, nonce, r, and s exactly."""
    vector_path = Path("tests/vectors/member1_rfc6979.json")
    fixture = json.loads(vector_path.read_text(encoding="utf-8"))
    assert fixture["source"].startswith("RFC 6979, Appendix A.2.5")
    secret = bytes.fromhex(fixture["private_key"])
    public = scalar_multiply_curve(
        int.from_bytes(secret, "big"), NIST_P256.G, NIST_P256
    )
    assert public == (
        int(fixture["public_key"]["x"], 16),
        int(fixture["public_key"]["y"], 16),
    )
    assert encode_point(public, NIST_P256) == (
        b"\x02" + public[0].to_bytes(32, "big")
        if public[1] % 2 == 0
        else b"\x03" + public[0].to_bytes(32, "big")
    )
    for vector in fixture["vectors"]:
        hash_name = vector.get("hash", "sha256").lower().replace("-", "")
        message = vector["message"].encode("ascii")
        digest = hashlib.new(hash_name, message).digest()
        nonce = next(
            _rfc6979_nonce_candidates(
                int.from_bytes(secret, "big"), digest, NIST_P256, hash_name
            )
        )
        assert nonce == int(vector["k"], 16)
        r, s = _sign(message, secret, NIST_P256, hash_name, low_s=False)
        assert (r, s) == (int(vector["r"], 16), int(vector["s"], 16))


def test_reference_library_cross_validation_100_deterministic_signatures() -> None:
    """Our RFC6979 signatures and verification interoperate with ecdsa."""
    random_source = random.Random(6979)
    for index in range(100):
        secret = random_source.randrange(1, CURVE.n)
        secret_bytes = secret.to_bytes(32, "big")
        message = f"reference comparison {index}".encode("ascii")
        reference_key = SigningKey.from_secret_exponent(
            secret, curve=SECP256k1, hashfunc=hashlib.sha256
        )
        reference_signature = reference_key.sign_deterministic(
            message,
            hashfunc=hashlib.sha256,
            sigencode=util.sigencode_string,
        )
        our_signature = sign(message, secret_bytes, low_s=False)
        assert our_signature == reference_signature
        reference_r, reference_s = util.sigdecode_string(
            reference_signature, CURVE.n
        )
        low_signature = sign(message, secret_bytes, low_s=True)
        low_r, low_s = decode_signature(low_signature)
        assert low_r == reference_r
        assert low_s in (reference_s, CURVE.n - reference_s)
        assert low_s <= CURVE.n // 2
        reference_key.verifying_key.verify(
            our_signature,
            message,
            hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_string,
        )
        assert verify(
            message,
            reference_signature,
            reference_key.verifying_key.to_string(encoding="compressed"),
            require_low_s=False,
        )


def test_malleability_low_s_and_explicit_nonce() -> None:
    """Low-s rejects the alternate signature, while explicit nonce reuse shares r."""
    secret, public = keygen(b"nonce attack demo key")
    nonce = 123456789
    first = sign(b"message one", secret, k=nonce, low_s=False)
    second = sign(b"message two", secret, k=nonce, low_s=False)
    first_r, first_s = decode_signature(first)
    second_r, _ = decode_signature(second)
    assert first_r == second_r
    assert first_s != 0
    canonical = encode_signature(first_r, min(first_s, CURVE.n - first_s))
    alternate = encode_signature(first_r, max(first_s, CURVE.n - first_s))
    assert verify(b"message one", canonical, public, require_low_s=True)
    assert verify(b"message one", alternate, public, require_low_s=False)
    assert not verify(b"message one", alternate, public, require_low_s=True)
    for _ in range(10):
        signature = sign(b"low-s message", secret)
        assert decode_signature(signature)[1] <= CURVE.n // 2
    for bad_nonce in (0, CURVE.n, -1, True):
        with pytest.raises(ValueError, match="k must"):
            sign(b"message", secret, k=bad_nonce)


@pytest.mark.parametrize(
    ("signature", "public_key"),
    [
        (b"", b""),
        (b"x" * 64, b"\x02" + bytes(32)),
        (_raw_signature(0, 1), b"\x02" + bytes(32)),
        (_raw_signature(1, 0), b"\x02" + bytes(32)),
        (_raw_signature(CURVE.n, 1), b"\x02" + bytes(32)),
        (_raw_signature(1, CURVE.n), b"\x02" + bytes(32)),
        (_raw_signature(1, 1), b"\x04" + bytes(32)),
        (_raw_signature(1, 1), b"\x02" + CURVE.p.to_bytes(32, "big")),
        (_raw_signature(1, 1), _off_curve_key()),
    ],
)
def test_verify_returns_false_for_malformed_inputs(
    signature: bytes, public_key: bytes
) -> None:
    """Malformed signature and SEC1 encodings are rejected without exceptions."""
    assert verify(b"message", signature, public_key) is False


def test_verify_rejects_non_bytes_and_invalid_options_without_raising() -> None:
    """Verification returns False for non-byte data and unknown options."""
    assert not verify("message", b"", b"")  # type: ignore[arg-type]
    assert not verify(b"message", bytearray(64), bytes(33))  # type: ignore[arg-type]
    assert not verify(b"message", bytes(64), bytes(33), unsupported=True)


def test_sign_and_signature_helpers_reject_invalid_values() -> None:
    """Signing, encoding, and decoding surface invalid input as ValueError."""
    secret = (1).to_bytes(32, "big")
    for bad_message in ("message", bytearray(b"message")):
        with pytest.raises(ValueError, match="message"):
            sign(bad_message, secret)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="secret key"):
        sign(b"message", b"")
    with pytest.raises(ValueError, match="unsupported signing option"):
        sign(b"message", secret, unknown=True)
    with pytest.raises(ValueError, match="low_s"):
        sign(b"message", secret, low_s=1)
    with pytest.raises(ValueError, match="signature"):
        decode_signature(b"short")
    with pytest.raises(ValueError, match="components"):
        encode_signature(0, 1)
    assert message_to_int(b"message") == int.from_bytes(
        hashlib.sha256(b"message").digest(), "big"
    )


def test_reference_signatures_verify_in_our_implementation() -> None:
    """Reference-generated signatures are accepted when low-s is not required."""
    secret = 123456789
    message = b"reference signature verification"
    reference_key = SigningKey.from_secret_exponent(
        secret, curve=SECP256k1, hashfunc=hashlib.sha256
    )
    signature = reference_key.sign_deterministic(
        message, hashfunc=hashlib.sha256, sigencode=util.sigencode_string
    )
    assert verify(
        message,
        signature,
        reference_key.verifying_key.to_string(encoding="compressed"),
        require_low_s=False,
    )
    with pytest.raises(BadSignatureError):
        reference_key.verifying_key.verify(
            sign(message + b"bad", secret.to_bytes(32, "big"), low_s=False),
            message,
            hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_string,
        )
