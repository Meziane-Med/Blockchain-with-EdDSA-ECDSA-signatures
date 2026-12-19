# Test vectors

| File | Source | Used by |
|---|---|---|
| `rfc6979_ecdsa_p256.json` | RFC 6979, Appendix A.2.5 (P-256, all 10 signatures) | `tests/test_vectors_rfc6979.py` |
| `rfc8032_ed25519.json` | RFC 8032, Section 7.1 (Ed25519, 5 vectors) | `tests/test_vectors_rfc8032.py` |
| `secp256k1_reference.json` | python-ecdsa `sign_deterministic`, cross-verified with pyca/cryptography. **Not an RFC vector.** | `tests/test_vectors_secp256k1.py` |
| `member1_rfc6979.json` | Member 1's subset of A.2.5 (unchanged) | `tests/test_ecdsa.py` |

RFC hex values are copied from the RFC text, never typed from memory. Each vector records its RFC section.
RFC 6979 has no secp256k1 vectors, so that file is reference-library data only.

Each fixture is checked twice: by an independent library (pyca/cryptography) and by the project code.
Ed25519 project tests validate the implementation against all five RFC vectors.
