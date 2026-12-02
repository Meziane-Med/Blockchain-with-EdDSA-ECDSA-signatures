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
