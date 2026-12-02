# Member 3 — Blockchain, benchmarks, and CI

**Branch:** `chain`  
**Goal:** implement the ledger and integration surface without implementing
cryptography or curve arithmetic.

## Dependencies and interfaces

- Needs from member 1: ECDSA module with the shared scheme contract.
- Needs from member 2: EdDSA module with the shared scheme contract.
- Provides to members 1, 2, and 4: transaction payload and chain-validation
  contract, CI, and integration harness.
- Target: CI and data model in M1; scheme integration in M2; benchmarks in M3.
  Calendar dates remain Day offsets until the deadline is confirmed.

## Checklist

- [ ] **T3.1** Maintain CI and pytest configuration for Python 3.10 and 3.12.
- [ ] **T3.2** Implement transaction canonical payload, ID, signing, and verification.
- [ ] **T3.3** Implement Merkle roots with documented odd-leaf duplication behavior.
- [ ] **T3.4** Implement block headers, hashing, and proof-of-work mining.
- [ ] **T3.5** Implement account balances, genesis allocations, and nonce accounting.
- [ ] **T3.6** Implement complete chain validation and scheme registry integration.
- [ ] **T3.7** Implement scheme and block-validation benchmarks, comparisons, and plots.

## Report and oral

Write blockchain design and evaluation chapters. Explain transaction encodings,
scheme-type dispatch, account validation, proof-of-work, and reproducible
benchmark methodology.

## Scope reminders

Single-process simulation; no sockets and no transaction fees. Keep validation
measurements separate from mining and use low PoW difficulty for benchmarks.
