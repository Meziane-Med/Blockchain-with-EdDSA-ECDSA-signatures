# Member 1 — ECDSA and mathematical foundations

**Branch:** `ecdsa`  
**Goal:** implement and validate ECDSA/secp256k1 and its mathematical
foundations. Domain parameters and RFC test vectors are sourced in code and
fixtures, not copied from memory.

## Dependencies and interfaces

- Needs from member 2: review of field/curve concepts and cross-explanation.
- Needs from member 3: agreed scheme-registry and transaction interfaces.
- Provides to member 2: reusable modular square root and generic compressed
  point decoding.
- Provides to member 3: the `crypto.ecdsa_scheme` scheme module and encoding
  contract below.
- Provides to member 4: nonce-reuse helpers and an exported secp256k1 curve.

## Checklist

- [x] **T1.1** Implement modular inverse and modular square root in `crypto/modmath.py`.
- [x] **T1.2** Implement secp256k1 point addition, doubling, infinity handling, and double-and-add.
- [x] **T1.3** Implement compressed public-key encoding/decompression and validate points.
- [x] **T1.4** Implement ECDSA key generation and SHA-256-once message processing.
- [x] **T1.5** Implement signing with RFC 6979 nonce, explicit demo-only `k`, and `low_s` option.
- [x] **T1.6** Implement verification, malformed-input rejection, and `require_low_s`.
- [x] **T1.7** Add RFC/reference tests and compare behavior with the `ecdsa` library.

## What Member 1 provides

| Consumer | Module | Function / signature | Meaning |
|---|---|---|---|
| Member 2 | `crypto.modmath` | `mod_sqrt(value: int, prime: int) -> int` | Canonical square root for any odd prime field; raises `ValueError` for non-residues. |
| Member 2 | `crypto.weierstrass` | `decode_point(encoded: bytes, curve: Curve = SECP256K1) -> tuple[int, int]` | Validates and decodes a compressed SEC 1 point for a chosen curve. |
| Member 3 | `crypto.ecdsa_scheme` | `keygen(seed: bytes \| None = None) -> tuple[bytes, bytes]` | Returns `(sk, pk)`; seed mode is deterministic for tests, no-seed mode samples securely. |
| Member 3 | `crypto.ecdsa_scheme` | `sign(msg: bytes, sk: bytes, **opts: object) -> bytes` | Returns fixed-width `r || s`; options are `k` and `low_s`. |
| Member 3 | `crypto.ecdsa_scheme` | `verify(msg: bytes, sig: bytes, pk: bytes, **opts: object) -> bool` | Returns false for malformed data; option `require_low_s` defaults true. |
| Member 4 | `crypto.ecdsa_scheme` | `public_key_from_secret(sk: bytes) -> bytes` | Derives a compressed secp256k1 public key. |
| Member 4 | `crypto.ecdsa_scheme` | `message_to_int(msg: bytes) -> int` | Hashes once with SHA-256 and applies ECDSA `bits2int`. |
| Member 4 | `crypto.ecdsa_scheme` | `encode_signature(r: int, s: int) -> bytes` / `decode_signature(sig: bytes) -> tuple[int, int]` | Encodes/decodes fixed-width `r || s` signatures. |
| Member 4 | `crypto.ecdsa_scheme` | `CURVE: Curve` | Exposes secp256k1 and its order `n`. |
| Members 2–4 | `crypto.weierstrass` | `Curve`, `point_add_affine`, `point_double_affine`, `scalar_multiply_affine`, `scalar_multiply_curve` | Generic reference and Jacobian curve operations, including curves with nonzero `a`. |

ECDSA encodings: secret key is 32-byte big-endian in `[1, n-1]`, public key
is a 33-byte compressed SEC 1 point, and signature is 64-byte big-endian
`r || s`. Messages are SHA-256 hashed exactly once. Python integer operations
are not constant-time; this implementation is for education only.

## Report and oral

Chapters 2 and 3 cover finite fields, Weierstrass group operations, ECDLP,
ECDSA signing and verification, the correctness argument, deterministic
nonces, low-s canonicalization, and implementation limitations.

### Oral talking points (4–5 minutes)

- Finite fields make division possible through modular inverses; Tonelli–Shanks recovers roots needed to decode compressed points.
- The Weierstrass chord-and-tangent formulas form an abelian group with infinity as identity and negated y-coordinates as inverses.
- Double-and-add makes scalar multiplication logarithmic in the scalar; Jacobian coordinates reduce expensive inversions.
- ECDSA signs a once-hashed message using a secret scalar, a public point, and a one-time nonce; verification reconstructs the nonce point algebraically.
- Reusing or biasing `k` can reveal the long-term secret; RFC 6979 makes nonce generation deterministic from the key and message.
- Low-s selects one of the equivalent `(r, s)` and `(r, n-s)` forms to prevent signature malleability.
- This Python implementation is educational, not constant-time, and must not be used for production secrets.
