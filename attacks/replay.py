"""Transaction replay: a controlled laboratory demonstration on the project's own chain.

Three different nonces exist in this project and must not be confused:

* the ECDSA nonce ``k`` is a per-signature secret inside the signature algorithm;
* the account nonce is a per-sender transaction counter that the chain validates;
* the proof-of-work nonce is the counter a miner varies to find a valid block hash.

Only the account nonce prevents replay. A signed transaction stays valid forever as a signature,
so a chain that does not track a per-sender counter would accept the same bytes again and move
the funds twice. Everything here uses laboratory keys and the project's own ``Blockchain``;
it is not an attack on any real system.
"""

from __future__ import annotations

import inspect

from chain.blockchain import Blockchain
from chain.schemes import SCHEMES
from chain.transaction import Transaction

LAB_DIFFICULTY_BITS = 8
GENESIS_AMOUNT = 100
TRANSFER_AMOUNT = 10


def supports_nonce_switch() -> bool:
    """Return True when ``Blockchain`` offers the ``enforce_account_nonce`` option."""
    return "enforce_account_nonce" in inspect.signature(Blockchain.__init__).parameters


def lab_keypair(scheme: str, label: bytes) -> tuple[bytes, bytes]:
    """Return a deterministic laboratory (secret key, public key) pair for a scheme."""
    return SCHEMES[scheme].keygen(label.ljust(32, b"\0"))


def new_lab_chain(
    genesis_balances: dict[str, int], enforce_account_nonce: bool | None = None
) -> Blockchain:
    """Create a low-difficulty chain; pass False only for the unsafe laboratory comparison."""
    if enforce_account_nonce is None:
        return Blockchain(genesis_balances, difficulty_bits=LAB_DIFFICULTY_BITS)
    if not supports_nonce_switch():
        raise NotImplementedError("Blockchain has no enforce_account_nonce option yet")
    return Blockchain(
        genesis_balances,
        difficulty_bits=LAB_DIFFICULTY_BITS,
        enforce_account_nonce=enforce_account_nonce,
    )


def signed_transfer(
    scheme: str,
    sender_keys: tuple[bytes, bytes],
    recipient_public: bytes,
    account_nonce: int,
    amount: int = TRANSFER_AMOUNT,
) -> Transaction:
    """Return a transfer signed with the sender's laboratory key."""
    secret, public = sender_keys
    transaction = Transaction(
        sender=public.hex(),
        recipient=recipient_public.hex(),
        amount=amount,
        account_nonce=account_nonce,
        timestamp=account_nonce + 1,
        scheme_type=scheme,
    )
    transaction.sign_with(secret)
    return transaction


def try_add_block(chain: Blockchain, transactions: list[Transaction]) -> tuple[bool, str]:
    """Submit a block through the public API and return (accepted, rejection reason)."""
    try:
        chain.add_block(transactions)
    except ValueError as error:
        return False, str(error)
    return True, ""


def balances(chain: Blockchain) -> dict[str, int]:
    """Return account balances derived from the public genesis state and block contents.

    This is a read-only display helper. It does not validate anything.
    """
    state = dict(chain.genesis_balances)
    for _, transactions in chain.blocks:
        for transaction in transactions:
            state[transaction.sender] = state.get(transaction.sender, 0) - transaction.amount
            state[transaction.recipient] = (
                state.get(transaction.recipient, 0) + transaction.amount
            )
    return state


def _print_balances(chain: Blockchain, names: dict[str, str]) -> None:
    state = balances(chain)
    shown = ", ".join(f"{names[address]}={state.get(address, 0)}" for address in names)
    print(f"   balances: {shown}")


def demo(scheme: str = "ecdsa") -> None:
    """Show replay rejection with account-nonce enforcement and acceptance without it."""
    alice = lab_keypair(scheme, b"armo-lab-replay-alice")
    bob = lab_keypair(scheme, b"armo-lab-replay-bob")
    names = {alice[1].hex(): "alice", bob[1].hex(): "bob"}
    genesis = {alice[1].hex(): GENESIS_AMOUNT}

    print(f"LABORATORY DEMO: transaction replay ({scheme}, lab keys, project's own chain)")
    print("Account nonce = per-sender counter checked by the chain. It is not the ECDSA k")
    print("and not the proof-of-work nonce.")

    print("A. Account-nonce enforcement ON (project default)")
    chain = new_lab_chain(genesis)
    original = signed_transfer(scheme, alice, bob[1], 0)
    accepted, _ = try_add_block(chain, [original])
    print(f"   1. transfer with account_nonce=0 accepted: {accepted}")
    accepted, reason = try_add_block(chain, [original])
    print(f"   2. identical transfer submitted again accepted: {accepted}")
    print(f"      reason: {reason}")
    print(f"      chain unchanged: blocks={len(chain.blocks)}, valid={chain.validate_chain()}")
    follow_up = [signed_transfer(scheme, alice, bob[1], nonce) for nonce in (1, 2)]
    accepted, _ = try_add_block(chain, follow_up)
    print(f"   3. nonces 1 and 2 in order accepted: {accepted}")
    skipped = signed_transfer(scheme, alice, bob[1], 5)
    accepted, reason = try_add_block(chain, [skipped])
    print(f"   4. nonce 5 (skipping 3 and 4) accepted: {accepted}")
    print(f"      reason: {reason}")
    _print_balances(chain, names)

    print("B. Account-nonce enforcement OFF (unsafe laboratory setting)")
    if not supports_nonce_switch():
        print("   not available: Blockchain has no enforce_account_nonce option yet")
        print("   (requested from member 3, see docs/REPLAY_INTERFACE.md)")
        return
    chain = new_lab_chain(genesis, enforce_account_nonce=False)
    original = signed_transfer(scheme, alice, bob[1], 0)
    accepted_first, _ = try_add_block(chain, [original])
    accepted_replay, _ = try_add_block(chain, [original])
    print(f"   1. transfer accepted: {accepted_first}")
    print(f"   2. identical transfer replayed and accepted: {accepted_replay}")
    print(f"      chain valid: {chain.validate_chain()}, blocks={len(chain.blocks)}")
    _print_balances(chain, names)
    debited_twice = balances(chain)[alice[1].hex()] == GENESIS_AMOUNT - 2 * TRANSFER_AMOUNT
    print(f"   alice was debited twice for one signed transfer: {debited_twice}")


if __name__ == "__main__":
    demo()
