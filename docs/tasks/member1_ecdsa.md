# Member 1 — ECDSA and mathematical foundations

**Branch:** `ecdsa`  
**Goal:** implement and validate ECDSA/secp256k1 and its mathematical
foundations. Do not copy cryptographic constants or vectors from memory.

## Dependencies and interfaces

- Needs from member 2: review of field/curve concepts and cross-explanation.
- Needs from member 3: agreed scheme-registry and transaction interfaces.
- Provides to member 2: reviewed modular square-root and point-decompression
  assistance when requested.
- Target: foundational work in M1, interface-ready implementation before M2
  integration; calendar dates are Day offsets pending a confirmed deadline.

## Checklist

- [ ] **T1.1** Implement modular inverse and modular square root in `crypto/modmath.py`.
- [ ] **T1.2** Implement secp256k1 point addition, doubling, infinity handling, and double-and-add.
- [ ] **T1.3** Implement compressed public-key encoding/decompression and validate points.
- [ ] **T1.4** Implement ECDSA key generation and SHA-256-once message processing.
- [ ] **T1.5** Implement signing with RFC 6979 nonce, explicit demo-only `k`, and `low_s` option.
- [ ] **T1.6** Implement verification, malformed-input rejection, and `require_low_s`.
- [ ] **T1.7** Add RFC/reference tests and compare behavior with the `ecdsa` library.

## Report and oral

Write the finite-field, Weierstrass, ECDLP, and ECDSA theory sections, including
the correctness argument. Explain the distinction between deterministic `k`
and the account / proof-of-work nonces.

## External interface reminder

`crypto.ecdsa_scheme` uses a 32-byte big-endian secret key, 33-byte compressed
public key, and fixed-width 64-byte big-endian `r || s` signature.
