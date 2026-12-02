# Project brief

**Program:** M1 Information Systems Security  
**Module:** ARMO  
**Supervisor:** Dr Djamila Dahmani  
**Title:** Blockchain with transactions signed by EdDSA (Ed25519) and ECDSA (secp256k1)

## Objectives

Build and evaluate a single-process blockchain that supports transactions signed
with EdDSA/Ed25519 and ECDSA/secp256k1. Implement the cryptographic algorithms
from scratch, compare them with reference libraries, test correctness and
security properties, and explain the design in a written report and oral defense.
This repository is a scaffold only; cryptographic implementation is assigned to
the members and must not be inferred or copied from memory.

## Foundations to study

- Finite fields and modular arithmetic.
- Weierstrass secp256k1: \(y^2 = x^3 + 7\), group law, point at infinity, and
  double-and-add scalar multiplication.
- Twisted Edwards curves and Ed25519; complete/unified Edwards addition
  formulas, point encoding, group/base-point order, and cofactor.
- The elliptic-curve discrete logarithm problem (ECDLP), Pollard rho, and baby
  step/giant step.
- SHA-256 and SHA-512, deterministic ECDSA nonces, and EdDSA key derivation.
- Merkle trees, small-order subgroups, signature malleability, and replay.

## Stages

1. **Theory:** derive the relevant formulas and provide correctness proofs.
2. **Cryptography:** implement both schemes from scratch, then compare them to
   reference libraries.
3. **Blockchain:** create transactions with an explicit scheme-type field and
   validate both signature types.
4. **Security:** investigate nonce reuse, malleability, replay, and biased
   nonces.
5. **Evaluation:** benchmark signing, verification, key/signature sizes, and
   block validation; analyze results.

## Deliverables

- Commented, type-annotated code with unit tests using RFC 6979 and RFC 8032
  vectors.
- A 20–30 page report.
- A 15–20 minute oral defense.

## Sources and implementation boundary

Normative vectors and curve parameters must be transcribed from their cited
standards or papers by the assigned owner and checked by a reviewer. No ECDSA,
EdDSA, curve arithmetic, or modular arithmetic is implemented in this scaffold.
