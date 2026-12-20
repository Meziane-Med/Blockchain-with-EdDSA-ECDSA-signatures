# Architecture

## Module map

```mermaid
flowchart LR
    TX[Transaction] --> SC[Scheme registry]
    SC --> EC[ECDSA module]
    SC --> ED[EdDSA module]
    SC --> DU[Opt-in dummy scheme]
    TX --> MR[Merkle tree]
    MR --> BL[Block header and proof of work]
    BL --> BC[Blockchain validation]
    BC --> SC
```

## Data flow

1. A transaction stores sender and recipient public keys as hex, amount,
   account sequence number, timestamp, scheme type, and signature.
2. Its canonical signing payload includes the `ARMO-BC-v1` domain tag and
   scheme type, in a fixed documented field order, but excludes the signature.
3. The selected scheme signs the payload. The transaction ID, derived from a
   canonical representation, is used as a Merkle leaf.
4. The block commits to the Merkle root and a proof-of-work header. The chain
   owns one difficulty target (16 leading zero bits by default); validation
   rejects blocks that declare a different target.
5. Chain validation checks block linkage, proof of work, recomputed Merkle root,
   scheme-selected signatures, account nonces, and sufficient balances. The
   account model has genesis balances and no fees.

Member 3 must specify and test the exact canonical byte encoding before
integration. JSON serialization defaults must not silently define a consensus
format.

## Scheme contract

Each scheme module exposes `SCHEME_NAME`, `PUBLIC_KEY_SIZE`, `SIGNATURE_SIZE`,
`keygen(seed: bytes | None) -> tuple[bytes, bytes]` returning `(sk, pk)`,
`sign(msg: bytes, sk: bytes, **opts) -> bytes`, and
`verify(msg: bytes, sig: bytes, pk: bytes, **opts) -> bool`. Verification must
return `False` on malformed input and must not raise.

### Encodings

- **ECDSA:** private key is 32-byte big-endian; public key is 33-byte compressed
  SEC1; signature is 64-byte `r || s`, each component 32-byte big-endian.
  Hash messages once with SHA-256. `sign(msg, sk, k=None, low_s=True)` uses an
  RFC 6979 deterministic nonce when `k` is omitted; explicit `k` is reserved for
  controlled attack demonstrations. Verification accepts
  `require_low_s=True`.
- **EdDSA:** secret key is a 32-byte seed; public key is 32 bytes; signature is
  64-byte `R || S`, as specified by RFC 8032 for Ed25519.

### Curve arithmetic

- `crypto/weierstrass.py` (ECDSA) computes in Jacobian coordinates and uses
  Shamir's trick in verification. Its affine reference is kept as `*_affine`.
- `crypto/edwards.py` (EdDSA) computes in extended homogeneous coordinates
  `(X, Y, Z, T)`, using the add and double formulas from RFC 8032 §5.1.4. One
  modular inversion happens per scalar multiplication, when the result is
  converted back to affine. The public functions `point_add` and
  `scalar_multiply` take and return affine `(x, y)` tuples. The affine
  reference is kept as `point_add_affine` and `scalar_multiply_affine`.
- Neither implementation is constant-time; both are educational.

## The three unrelated nonces

1. **ECDSA secret nonce `k`:** ephemeral secret scalar used once per signature;
   reuse or bias can expose the private key.
2. **Account nonce:** per-account sequence number used to prevent transaction
   replay and enforce transaction order.
3. **Proof-of-work nonce:** public block-header counter searched to satisfy the
   configured difficulty.

## Known Merkle caveat

At any level with an odd number of hashes, the last hash is duplicated. This
simple convention can make different transaction lists yield the same root in
some tree constructions; document and analyze this ambiguity in the report.

## Glossary

ECDLP is the elliptic-curve discrete logarithm problem. A cofactor is the ratio
between a curve group's full order and the order of its prime-order subgroup.
Low-s ECDSA canonicalization rejects one of the equivalent `(r, s)` and
`(r, n-s)` forms.
