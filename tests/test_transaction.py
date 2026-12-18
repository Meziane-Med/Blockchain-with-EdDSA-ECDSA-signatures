"""Tests for transaction encoding, signing, and verification."""

import pytest

from chain.schemes import SCHEMES
from chain.transaction import DOMAIN, Transaction


def _signed_dummy_transaction() -> Transaction:
    private_key, public_key = SCHEMES["dummy"].keygen(b"t" * 32)
    transaction = Transaction(
        sender=public_key.hex(),
        recipient="recipient-key",
        amount=7,
        account_nonce=2,
        timestamp=123,
        scheme_type="dummy",
    )
    transaction.sign_with(private_key)
    return transaction


def test_signing_payload_is_canonical_and_excludes_signature() -> None:
    transaction = Transaction("sender", "recipient", 7, 2, 123, "dummy")
    expected = DOMAIN + b'|["dummy","sender","recipient",7,2,123]'

    assert transaction.signing_payload() == expected


def test_sign_and_verify_round_trip() -> None:
    transaction = _signed_dummy_transaction()

    assert transaction.verify()


def test_verification_rejects_tampering_and_malformed_inputs() -> None:
    transaction = _signed_dummy_transaction()
    transaction.amount += 1
    assert not transaction.verify()

    transaction = _signed_dummy_transaction()
    transaction.signature = "not-hex"
    assert not transaction.verify()

    transaction = _signed_dummy_transaction()
    transaction.sender = "AB" + transaction.sender[2:]
    assert not transaction.verify()

    transaction = _signed_dummy_transaction()
    transaction.signature = transaction.signature.upper()
    assert not transaction.verify()


def test_verification_returns_false_if_scheme_raises(monkeypatch) -> None:
    transaction = _signed_dummy_transaction()

    def raising_verify(*args, **kwargs):
        raise RuntimeError("malformed input rejected unexpectedly")

    monkeypatch.setattr(SCHEMES["dummy"], "verify", raising_verify)

    assert not transaction.verify()


def test_unknown_scheme_cannot_sign_and_does_not_verify() -> None:
    transaction = Transaction("sender", "recipient", 1, 0, 0, "missing")

    with pytest.raises(ValueError, match="Unknown signature scheme"):
        transaction.sign_with(b"key")
    assert not transaction.verify()

    transaction.scheme_type = []
    assert not transaction.verify()


def test_transaction_id_includes_signature() -> None:
    transaction = _signed_dummy_transaction()
    first_id = transaction.txid()
    transaction.signature = "00" * SCHEMES["dummy"].SIGNATURE_SIZE

    assert transaction.txid() != first_id
    assert transaction.to_dict()["signature"] == transaction.signature


def test_transaction_id_rejects_non_ascii_signature() -> None:
    transaction = _signed_dummy_transaction()
    transaction.signature = "\u00e9"

    with pytest.raises(ValueError, match="ASCII"):
        transaction.txid()
