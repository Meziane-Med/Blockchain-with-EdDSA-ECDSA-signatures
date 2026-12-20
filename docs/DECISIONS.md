# Decisions

The following are **default, pending supervisor confirmation**. Email the
supervisor about decisions 1–3 before implementation locks them in.

1. **ECDSA vector scope:** RFC 6979 appendix vectors target NIST curves, not
   secp256k1. Keep ECDSA curve-generic and test with NIST vectors plus
   reference-library data for secp256k1.
2. **Ledger model:** account balances initialized at genesis, no transaction
   fees.
3. **Network:** simulate nodes in one process; no sockets.
4. **Report and oral language / individual vs group grading:** ask the
   supervisor.
5. **Encodings:** follow [ARCHITECTURE.md](./ARCHITECTURE.md).
6. **ECDSA message hashing:** SHA-256 exactly once before ECDSA.
7. **EdDSA verification:** choose whether verification uses cofactor
   multiplication, document the choice, and test it against the chosen
   reference behavior.
8. **Nonce attacks:** discuss biased-nonce attacks theoretically; demonstrate
   nonce reuse fully in a controlled test.
9. **Benchmarks:** use low proof-of-work difficulty and measure validation
   separately from mining.

## Implementation decisions to record

TODO: add dated entries when the supervisor confirms or the team makes a
reproducible technical choice.

### 2026-12-20: Ed25519 arithmetic in extended coordinates

- **Decision:** `crypto/edwards.py` uses extended homogeneous coordinates
  `(X, Y, Z, T)` with x = X/Z, y = Y/Z, xy = T/Z. The add and double formulas
  are copied from the text of RFC 8032 §5.1.4. There is one modular inversion
  per scalar multiplication, when the result is converted to affine.
- **Why:** the affine version did two inversions per addition and per
  doubling. That made EdDSA look 15–28× slower than ECDSA, which already used
  Jacobian coordinates. The gap came from the implementation, not the
  algorithm.
- **No behaviour change:** public names, signatures and affine return values
  are unchanged. Encodings, clamping, the `S < l` check, small-order
  rejection, decoding errors and cofactored verification are unchanged. Keys
  and signatures are identical byte for byte to the previous code, checked on
  200 seeds against base commit `401526e`, `cryptography` and PyNaCl.
- **Reference kept:** `point_add_affine` and `scalar_multiply_affine` stay
  for tests (`tests/test_ed25519_extended.py`) and comparisons.
- **Out of scope:** precomputed tables, windowing, and Shamir's trick for
  verification. Constant-time execution is also not provided.
