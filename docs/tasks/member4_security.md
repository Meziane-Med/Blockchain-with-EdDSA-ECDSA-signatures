# Member 4 — Security, vectors, and report integration

**Branch:** `security`  
**Goal:** source all vectors, build controlled security demonstrations, and
integrate the final report. Do not write vectors or constants from memory.

## Dependencies and interfaces

- Needs from members 1 and 2: stable signature APIs and testable implementations.
- Needs from member 3: transaction/account nonce behavior and block integration.
- Provides to members 1 and 2: source-cited vector fixtures early in M1.
- Provides to all members: reviewed report skeleton, security chapter, and
  final proofreading. Dates are Day offsets pending a confirmed deadline.

## Checklist

- [ ] **T4.1** Collect RFC 6979 and RFC 8032 test vectors into `tests/vectors/`, recording source sections.
- [ ] **T4.2** Create report skeleton and verify every bibliography entry before citation.
- [ ] **T4.3** Implement controlled ECDSA nonce-reuse key-recovery demonstration.
- [ ] **T4.4** Demonstrate ECDSA `(r, s)` / `(r, n-s)` malleability with and without low-s.
- [ ] **T4.5** Demonstrate transaction replay with and without account nonce enforcement.
- [ ] **T4.6** Write a sourced theoretical note on biased-nonce attacks.
- [ ] **T4.7** Integrate and proofread the final report and security discussion.

## Report and oral

Own the security chapter, introduction, and conclusion. Explain the threat
model, controlled demonstrations, mitigations, and limitations; ensure results
are not presented as attacks on real systems.
