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

- [x] **T3.1** Maintain CI and pytest configuration for Python 3.10 and 3.12.
- [x] **T3.2** Implement transaction canonical payload, ID, signing, and verification.
- [x] **T3.3** Implement Merkle roots with documented odd-leaf duplication behavior.
- [x] **T3.4** Implement block headers, hashing, and proof-of-work mining.
- [x] **T3.5** Implement account balances, genesis allocations, and nonce accounting.
- [x] **T3.6** Implement complete chain validation and scheme registry integration.
- [x] **T3.7** Implement scheme and block-validation benchmarks, comparisons, and plots.

T3.6 is exercised with both ECDSA and EdDSA, with the development-only dummy
scheme retained for validation throughput measurements. The 20-iteration
scheme and block-validation results and plots are recorded in
`benchmarks/results/`; the chain measurements isolate validation from mining.

## Report and oral

Write blockchain design and evaluation chapters. Explain transaction encodings,
scheme-type dispatch, account validation, proof-of-work, and reproducible
benchmark methodology.

## Scope reminders

Single-process simulation; no sockets and no transaction fees. Keep validation
measurements separate from mining and use low PoW difficulty for benchmarks.
