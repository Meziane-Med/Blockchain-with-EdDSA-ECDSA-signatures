"""Replay-protection tests (T4.5) through the public Blockchain.add_block interface."""

import pytest

from attacks.malleability import malleate_encoded
from attacks.replay import (
    GENESIS_AMOUNT,
    TRANSFER_AMOUNT,
    balances,
    demo,
    lab_keypair,
    new_lab_chain,
    signed_transfer,
    supports_nonce_switch,
    try_add_block,
)

SCHEMES = ["ecdsa", "eddsa"]
needs_switch = pytest.mark.skipif(
    not supports_nonce_switch(), reason="Blockchain has no enforce_account_nonce option yet"
)


def _keys(scheme: str, label: bytes) -> tuple[bytes, bytes]:
    try:
        return lab_keypair(scheme, label)
    except NotImplementedError:
        pytest.skip(f"{scheme} not implemented yet")


@pytest.fixture(params=SCHEMES)
def lab(request: pytest.FixtureRequest) -> tuple:
    """Return (scheme, alice keys, bob keys, genesis balances) for each signature scheme."""
    scheme = request.param
    alice = _keys(scheme, b"test-replay-alice")
    bob = _keys(scheme, b"test-replay-bob")
    return scheme, alice, bob, {alice[1].hex(): GENESIS_AMOUNT}


def test_replay_in_later_block_is_rejected_and_chain_unchanged(lab: tuple) -> None:
    """An identical transaction cannot be applied twice, and rejection changes nothing."""
    scheme, alice, bob, genesis = lab
    chain = new_lab_chain(genesis)
    original = signed_transfer(scheme, alice, bob[1], 0)
    assert try_add_block(chain, [original]) == (True, "")
    before = balances(chain)

    accepted, reason = try_add_block(chain, [original])

    assert not accepted
    assert "account nonce" in reason
    assert len(chain.blocks) == 1 and chain.validate_chain()
    assert balances(chain) == before


def test_replay_inside_one_block_is_rejected(lab: tuple) -> None:
    """The same transaction twice in one block fails on the second copy."""
    scheme, alice, bob, genesis = lab
    chain = new_lab_chain(genesis)
    original = signed_transfer(scheme, alice, bob[1], 0)

    accepted, reason = try_add_block(chain, [original, original])

    assert not accepted and "account nonce" in reason
    assert chain.blocks == []


def test_sequential_nonces_are_accepted_across_and_within_blocks(lab: tuple) -> None:
    """Nonces 0, 1, 2, 3 are accepted in order, whether in separate blocks or in one."""
    scheme, alice, bob, genesis = lab
    chain = new_lab_chain(genesis)
    txs = [signed_transfer(scheme, alice, bob[1], nonce) for nonce in range(4)]

    assert try_add_block(chain, [txs[0]])[0]
    assert try_add_block(chain, [txs[1]])[0]
    assert try_add_block(chain, [txs[2], txs[3]])[0]

    assert chain.validate_chain() and len(chain.blocks) == 3
    assert balances(chain)[alice[1].hex()] == GENESIS_AMOUNT - 4 * TRANSFER_AMOUNT


def test_reusing_a_lower_nonce_after_a_higher_one_is_rejected(lab: tuple) -> None:
    """After nonces 0 and 1 are used, a different transaction with nonce 0 is rejected."""
    scheme, alice, bob, genesis = lab
    chain = new_lab_chain(genesis)
    assert try_add_block(chain, [signed_transfer(scheme, alice, bob[1], 0)])[0]
    assert try_add_block(chain, [signed_transfer(scheme, alice, bob[1], 1)])[0]

    different_amount = signed_transfer(scheme, alice, bob[1], 0, amount=5)
    accepted, reason = try_add_block(chain, [different_amount])

    assert not accepted and "account nonce" in reason
    assert len(chain.blocks) == 2


def test_out_of_order_nonces_in_one_block_are_rejected(lab: tuple) -> None:
    """Order matters: [nonce 1, nonce 0] fails while [nonce 0, nonce 1] passes."""
    scheme, alice, bob, genesis = lab
    first = signed_transfer(scheme, alice, bob[1], 0)
    second = signed_transfer(scheme, alice, bob[1], 1)

    assert not try_add_block(new_lab_chain(genesis), [second, first])[0]
    assert try_add_block(new_lab_chain(genesis), [first, second])[0]


def test_changing_the_account_nonce_invalidates_the_signature(lab: tuple) -> None:
    """The nonce is signed, so an attacker cannot relabel a transaction to make it fresh."""
    scheme, alice, bob, genesis = lab
    original = signed_transfer(scheme, alice, bob[1], 0)
    assert original.verify()
    original.account_nonce = 1
    assert not original.verify()
    assert not try_add_block(new_lab_chain(genesis), [original])[0]


def test_account_nonces_are_counted_per_sender(lab: tuple) -> None:
    """Alice's counter does not affect Bob's: both start at 0 independently."""
    scheme, alice, bob, _ = lab
    genesis = {alice[1].hex(): GENESIS_AMOUNT, bob[1].hex(): GENESIS_AMOUNT}
    chain = new_lab_chain(genesis)
    assert try_add_block(chain, [signed_transfer(scheme, alice, bob[1], 0)])[0]
    assert try_add_block(chain, [signed_transfer(scheme, bob, alice[1], 0)])[0]
    assert not try_add_block(chain, [signed_transfer(scheme, bob, alice[1], 0)])[0]


def test_malleated_ecdsa_signature_is_rejected_by_the_chain() -> None:
    """The (r, n-s) twin changes the txid but fails verify, so it cannot be a fresh replay."""
    alice, bob = _keys("ecdsa", b"test-replay-alice"), _keys("ecdsa", b"test-replay-bob")
    original = signed_transfer("ecdsa", alice, bob[1], 0)
    twin = signed_transfer("ecdsa", alice, bob[1], 0)
    twin.signature = malleate_encoded(bytes.fromhex(original.signature)).hex()

    assert twin.signature != original.signature
    assert twin.txid() != original.txid()
    assert not twin.verify()
    assert not try_add_block(new_lab_chain({alice[1].hex(): GENESIS_AMOUNT}), [twin])[0]


@needs_switch
@pytest.mark.parametrize("scheme", SCHEMES)
def test_replay_is_accepted_without_enforcement_and_debits_twice(scheme: str) -> None:
    """With the nonce check off, the same signed transfer moves funds twice."""
    alice, bob = _keys(scheme, b"test-replay-alice"), _keys(scheme, b"test-replay-bob")
    chain = new_lab_chain({alice[1].hex(): GENESIS_AMOUNT}, enforce_account_nonce=False)
    original = signed_transfer(scheme, alice, bob[1], 0)

    assert try_add_block(chain, [original])[0]
    assert try_add_block(chain, [original])[0]

    assert chain.validate_chain()
    state = balances(chain)
    assert state[alice[1].hex()] == GENESIS_AMOUNT - 2 * TRANSFER_AMOUNT
    assert state[bob[1].hex()] == 2 * TRANSFER_AMOUNT


@needs_switch
def test_disabled_enforcement_still_requires_a_valid_signature() -> None:
    """Switching the nonce check off must not weaken signature verification."""
    alice, bob = _keys("ecdsa", b"test-replay-alice"), _keys("ecdsa", b"test-replay-bob")
    chain = new_lab_chain({alice[1].hex(): GENESIS_AMOUNT}, enforce_account_nonce=False)
    forged = signed_transfer("ecdsa", alice, bob[1], 0)
    forged.amount += 1
    assert not try_add_block(chain, [forged])[0]


def test_demo_runs_and_reports_both_halves(capsys: pytest.CaptureFixture[str]) -> None:
    """The demo prints the enforcement-on results and either the off results or a clear note."""
    demo()
    output = capsys.readouterr().out
    assert "identical transfer submitted again accepted: False" in output
    assert "chain unchanged: blocks=1, valid=True" in output
    if supports_nonce_switch():
        assert "alice was debited twice for one signed transfer: True" in output
    else:
        assert "not available" in output
