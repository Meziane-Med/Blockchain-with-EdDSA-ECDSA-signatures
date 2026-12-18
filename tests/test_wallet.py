"""Tests for wallet creation and encrypted persistence."""

import json

import pytest

from chain.wallet import load_wallet, new_wallet, save_wallet


def test_wallet_round_trip_is_encrypted(tmp_path):
    wallet = new_wallet("dummy")
    wallet_path = tmp_path / "wallet.json"

    save_wallet(wallet, wallet_path, "correct horse battery staple")

    saved_data = json.loads(wallet_path.read_text(encoding="utf-8"))
    assert "private_key" not in saved_data
    assert load_wallet(wallet_path, "correct horse battery staple") == wallet


def test_load_wallet_rejects_wrong_password(tmp_path):
    wallet_path = tmp_path / "wallet.json"
    save_wallet(new_wallet("dummy"), wallet_path, "right password")

    with pytest.raises(ValueError, match="Incorrect wallet password"):
        load_wallet(wallet_path, "wrong password")


def test_new_wallet_rejects_unknown_scheme():
    with pytest.raises(ValueError, match="Unknown signature scheme"):
        new_wallet("unknown")
