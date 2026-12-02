# Member 2 — EdDSA and Edwards curves

**Branch:** `eddsa`  
**Goal:** implement and validate Ed25519/EdDSA and explain the underlying
twisted-Edwards group. Do not copy constants or vectors from memory.

## Dependencies and interfaces

- Needs from member 1: reviewed modular square-root and point-decompression
  assistance if needed.
- Needs from member 3: agreed scheme-registry and transaction interfaces.
- Provides to members 1 and 3: stable EdDSA scheme interface for integration.
- Target: complete implementation in M1 and integrate in M2; dates are Day
  offsets pending a confirmed deadline.

## Checklist

- [ ] **T2.1** Source and document Ed25519 constants from the normative sources.
- [ ] **T2.2** Implement complete Edwards addition formulas.
- [ ] **T2.3** Implement scalar multiplication and base-point operations.
- [ ] **T2.4** Implement validated 32-byte little-endian point encoding/decoding.
- [ ] **T2.5** Implement seed derivation with SHA-512 and scalar clamping.
- [ ] **T2.6** Implement Ed25519 signing and verification per RFC 8032.
- [ ] **T2.7** Add RFC 8032 tests, reject `S >= l` and small-order points, and compare with PyNaCl.

## Report and oral

Write the twisted-Edwards, EdDSA theory and correctness proof, cofactor
handling, and resistance discussion covering nonce faults and side channels.
Document the selected cofactor-verification behavior.

## External interface reminder

The secret key is a 32-byte seed, public key is 32 bytes, and signature is
64-byte `R || S` according to RFC 8032.
