# T4.5 replay demonstration: interface needed from Member 3

Status checked against `origin/main` and `origin/chain`: `Transaction.signing_payload`, `txid`,
`sign_with`, `verify` and `Blockchain.validate_chain` raise `NotImplementedError`, and
`Blockchain` has no method to add a block. The demo cannot be written or tested until the
items below exist. Member 4 will not invent a different interface.

## Required, with the exact behaviour the demo relies on

1. `Transaction.signing_payload()` includes `account_nonce` (already stated in `ARCHITECTURE.md`),
   so changing the nonce invalidates the signature. `sign_with(sk)` and `verify()` work for
   `scheme_type == "ecdsa"`.
2. `Blockchain(genesis_balances, enforce_account_nonce: bool = True)`. The default must stay
   `True`. The `False` setting exists only so the laboratory can show what goes wrong without
   the rule, and must be documented as unsafe.
3. A way to append transactions and get a validation result, for example
   `add_block(transactions) -> bool` (mines the block, applies or rejects the transactions) and
   `validate_chain() -> bool`. Rejection must be observable (return value or a named exception).
4. Read access: `balance(address: str) -> int` and `next_account_nonce(address: str) -> int`.

## Rules the demo will test

| Step | Setting | Action | Expected |
|---|---|---|---|
| 1 | enforcement off | submit signed tx A (nonce n) | accepted, sender debited once |
| 2 | enforcement off | submit the identical tx A again | accepted, sender debited twice (replay works) |
| 3 | enforcement on | submit signed tx A | accepted, `next_account_nonce` increases by 1 |
| 4 | enforcement on | submit the identical tx A again | rejected, balances unchanged |
| 5 | enforcement on | submit nonces n+1, n+2 in order | accepted; skipping a nonce or going backwards is rejected |

## Questions for Member 3

- Does the first valid account nonce start at 0 or 1?
- Is a replay inside the same block treated the same as a replay in a later block?
- Does `txid()` include the signature? (Relevant for malleability, T4.4.)
- Does rejection return `False` or raise, and which exception?

Keep the three nonces apart in code and names: ECDSA `k`, `account_nonce`, `pow_nonce`.
