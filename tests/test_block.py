"""Tests for proof-of-work mining."""

import pytest

from chain.block import Block


def test_mine_at_maximum_difficulty_requires_256_leading_zero_bits(monkeypatch) -> None:
    block = Block(0, "0" * 64, "0" * 64, 0, 256)
    hashes = iter(["1" + "0" * 63, "0" * 64])
    monkeypatch.setattr(block, "hash", lambda: next(hashes))

    block.mine()

    assert block.pow_nonce == 1


def test_has_valid_pow_checks_leading_zero_bits(monkeypatch) -> None:
    block = Block(0, "0" * 64, "0" * 64, 0, 4)
    monkeypatch.setattr(block, "hash", lambda: "0f" + "0" * 62)

    assert block.has_valid_pow()

    monkeypatch.setattr(block, "hash", lambda: "1f" + "0" * 62)
    assert not block.has_valid_pow()


def test_has_valid_pow_handles_boundary_difficulties(monkeypatch) -> None:
    block = Block(0, "0" * 64, "0" * 64, 0, 0)
    monkeypatch.setattr(block, "hash", lambda: "f" * 64)
    assert block.has_valid_pow()

    block.difficulty_bits = 256
    monkeypatch.setattr(block, "hash", lambda: "0" * 64)
    assert block.has_valid_pow()
    monkeypatch.setattr(block, "hash", lambda: "0" * 63 + "1")
    assert not block.has_valid_pow()


def test_has_valid_pow_rejects_out_of_range_difficulty() -> None:
    block = Block(0, "0" * 64, "0" * 64, 0, 257)

    assert not block.has_valid_pow()


def test_difficulty_must_be_an_integer_not_a_boolean_or_string() -> None:
    for difficulty_bits in (True, "8", None):
        block = Block(0, "0" * 64, "0" * 64, 0, difficulty_bits)

        assert not block.has_valid_pow()
        with pytest.raises(ValueError):
            block.mine()
