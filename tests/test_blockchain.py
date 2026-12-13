"""Tests for chain linkage and account-state validation."""

import pytest

from chain.block import Block
from chain.blockchain import Blockchain
from chain.merkle import merkle_root
from chain.schemes import SCHEMES
from chain.transaction import Transaction

_ZERO_HASH = "0" * 64


def _new_chain(genesis_balances: dict[str, int] | None = None) -> Blockchain:
    return Blockchain(genesis_balances, difficulty_bits=8)


def _keypair(label: bytes) -> tuple[bytes, bytes]:
    return SCHEMES["dummy"].keygen(label.ljust(32, b"\0"))


def _transaction(
    sender_sk: bytes,
    sender_pk: bytes,
    recipient_pk: bytes,
    nonce: int,
    amount: int,
) -> Transaction:
    transaction = Transaction(
        sender=sender_pk.hex(),
        recipient=recipient_pk.hex(),
        amount=amount,
        account_nonce=nonce,
        timestamp=nonce + 1,
        scheme_type="dummy",
    )
    transaction.sign_with(sender_sk)
    return transaction


def _append_block(
    chain: Blockchain, transactions: list[Transaction]
) -> Block:
    previous_hash = chain.blocks[-1][0].hash() if chain.blocks else _ZERO_HASH
    block = Block(
        index=len(chain.blocks),
        prev_hash=previous_hash,
        merkle_root=merkle_root(
            [bytes.fromhex(transaction.txid()) for transaction in transactions]
        ).hex(),
        timestamp=len(chain.blocks) + 1,
        difficulty_bits=chain.difficulty_bits,
    )
    block.mine()
    chain.blocks.append((block, transactions))
    return block


def test_valid_chain_updates_balances_and_nonces() -> None:
    alice_sk, alice_pk = _keypair(b"alice")
    bob_sk, bob_pk = _keypair(b"bob")
    carol_sk, carol_pk = _keypair(b"carol")
    chain = _new_chain({alice_pk.hex(): 10})
    _append_block(chain, [_transaction(alice_sk, alice_pk, bob_pk, 0, 7)])
    _append_block(chain, [_transaction(bob_sk, bob_pk, carol_pk, 0, 3)])

    assert chain.validate_chain()


def test_empty_chain_is_valid() -> None:
    assert _new_chain().validate_chain()


def test_rejects_bad_linkage_pow_and_merkle_root() -> None:
    bad_link = _new_chain()
    block = _append_block(bad_link, [])
    block.prev_hash = "1" * 64
    assert not bad_link.validate_chain()

    bad_pow = _new_chain()
    block = _append_block(bad_pow, [])
    while block.has_valid_pow():
        block.pow_nonce += 1
    assert not bad_pow.validate_chain()

    bad_merkle = _new_chain()
    block = _append_block(bad_merkle, [])
    block.merkle_root = "1" * 64
    assert not bad_merkle.validate_chain()


def test_rejects_invalid_signature_nonce_and_insufficient_funds() -> None:
    alice_sk, alice_pk = _keypair(b"alice")
    _, bob_pk = _keypair(b"bob")

    invalid_signature_chain = _new_chain({alice_pk.hex(): 10})
    transaction = _transaction(alice_sk, alice_pk, bob_pk, 0, 1)
    transaction.signature = "00" * 32
    _append_block(invalid_signature_chain, [transaction])
    assert not invalid_signature_chain.validate_chain()

    wrong_nonce_chain = _new_chain({alice_pk.hex(): 10})
    _append_block(wrong_nonce_chain, [_transaction(alice_sk, alice_pk, bob_pk, 1, 1)])
    assert not wrong_nonce_chain.validate_chain()

    insufficient_chain = _new_chain({alice_pk.hex(): 1})
    _append_block(insufficient_chain, [_transaction(alice_sk, alice_pk, bob_pk, 0, 2)])
    assert not insufficient_chain.validate_chain()


def test_validation_returns_reason_for_unknown_sender_without_mutating_state() -> None:
    alice_sk, alice_pk = _keypair(b"alice")
    _, bob_pk = _keypair(b"bob")
    chain = _new_chain()
    _append_block(chain, [_transaction(alice_sk, alice_pk, bob_pk, 0, 1)])
    original_balances = chain.genesis_balances.copy()

    valid, reason = chain.validate_chain_with_reason()

    assert not valid
    assert "unknown sender" in reason
    assert chain.genesis_balances == original_balances


def test_chain_rejects_block_with_lower_declared_difficulty() -> None:
    chain = _new_chain()
    block = _append_block(chain, [])
    block.difficulty_bits = 0

    assert not chain.validate_chain()


def test_chain_default_difficulty_and_invalid_configuration() -> None:
    assert Blockchain().difficulty_bits == 16

    for difficulty_bits in (-1, 257, True):
        with pytest.raises(ValueError):
            Blockchain(difficulty_bits=difficulty_bits)


def test_chain_rejects_addresses_outside_registered_key_sizes() -> None:
    chain = Blockchain({("00" * 64): 10})

    assert not chain.validate_chain()


def test_add_block_mines_appends_and_returns_block() -> None:
    chain = _new_chain()

    block = chain.add_block([], timestamp=42)

    assert len(chain.blocks) == 1
    assert chain.blocks[0] == (block, [])
    assert block.index == 0
    assert block.prev_hash == _ZERO_HASH
    assert block.timestamp == 42
    assert block.difficulty_bits == chain.difficulty_bits
    assert block.has_valid_pow()
    assert chain.validate_chain()


def test_add_block_rejects_invalid_transaction_atomically() -> None:
    chain = _new_chain()
    original_blocks = chain.blocks.copy()

    with pytest.raises(ValueError):
        chain.add_block([object()])

    assert chain.blocks == original_blocks
