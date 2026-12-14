# T4.5 replay demonstration: interface with Member 3's chain

Checked against `chain` (commit 8aa60f2). The demonstration and tests use the real `Blockchain` and
`Transaction`; nothing is duplicated.

## What the chain already provides (used as is)

- `Transaction.signing_payload()` includes `account_nonce`, so changing it invalidates the signature.
- `Transaction.txid()` hashes the payload and the signature.
- `Blockchain.add_block(transactions)` mines and appends a block. On any validation failure it removes
  the block and raises `ValueError` with a reason, leaving the chain unchanged.
- Validation requires each sender's `account_nonce` to equal that sender's next expected nonce,
  starting at 0, evaluated in chain order (also inside one block). The failure reason contains
  "account nonce".
- `Transaction.verify()` uses the default `require_low_s=True`, so malleated ECDSA signatures are rejected.

## One change requested from Member 3

`Blockchain.__init__` has no way to turn the account-nonce check off, which the demonstration needs
to show what a replay does without it.

Request: add a keyword-only option `enforce_account_nonce: bool = True` to `Blockchain.__init__`.

- When `False`, skip only the comparison `transaction.account_nonce != next_nonces.get(sender, 0)`.
- Keep the signature, balance and field checks unchanged.
- The default `True` leaves every existing test and behaviour unchanged.
- The `False` setting exists only for the security laboratory and must be documented as unsafe.

No other change is needed. A balance accessor is optional: the demonstration derives balances from
`genesis_balances` and `blocks`.

## How the security branch uses it

`attacks/replay.py` detects the option with `inspect`, so the code works before and after the change.
Tests that need the option are skipped until it exists. They then run without any edit.

| Case | Enforcement | Expected |
|---|---|---|
| Same signed transaction submitted twice | on (default) | second submission raises `ValueError`, chain unchanged |
| Nonces 0, 1, 2 in order | on | accepted |
| Skipped, reused or misordered nonce | on | rejected |
| Same signed transaction submitted twice | off | accepted twice, sender debited twice |
| Forged or altered transaction | off | still rejected (signature check stays) |

Keep the three nonces apart in code and names: ECDSA `k`, `account_nonce`, `pow_nonce`.
