# Team plan

## Roles

| Member | Ownership | Branch |
|---|---|---|
| 1 | ECDSA, modular math, Weierstrass foundations | `ecdsa` |
| 2 | EdDSA, Ed25519, Edwards foundations | `eddsa` |
| 3 | Blockchain, CI, benchmarks, integration | `chain` |
| 4 | Attack demonstrations, RFC vectors, report integration | `security` |

Members are identified only by number throughout repository materials.

## Critical path

EdDSA implementation → integration of both real schemes → benchmarks and final
evaluation. Member 4 gathers source-verified vectors early; both cryptography
owners should stabilize their interfaces before integration.

## Phases and dates

`DEADLINE` is currently `YYYY-MM-DD`. Let **N** be the number of project days
from kickoff through the deadline; the percentage-based offsets below can be
converted to calendar dates once the deadline and kickoff are confirmed.

| Phase | Allocation | Target |
|---|---:|---|
| M0 — kickoff | 2 hours | Day 0 |
| M1 — foundations and implementations | 35% | Day 0–0.35N |
| M2 — integration | 20% | Day 0.35N–0.55N |
| M3 — attacks and benchmarks | 25% | Day 0.55N–0.80N |
| M4 — report and rehearsal | 20% | Day 0.80N–N |

The exact day offsets depend on the confirmed project start and deadline.

```mermaid
flowchart LR
    M0[M0 kickoff] --> M1[M1 foundations and implementations]
    M1 --> M2[M2 integration]
    M2 --> M3[M3 attacks and benchmarks]
    M3 --> M4[M4 report and rehearsal]
    V[Member 4: collect vectors early] --> T[Crypto tests]
    T --> M2
```

## Workflow

- Each member works on their named branch, then opens small pull requests into
  `main`; no force-pushing.
- Use conventional commits. Each pull request has one reviewer.
- Review pairs: members 1 ↔ 2 and members 3 ↔ 4; the same pair covers absences.
- Definition of Done: implementation works, is commented and type-annotated,
  relevant tests pass, and the report paragraph is written.
- Daily update: three lines (done, next, blocked). Hold two 15-minute syncs per
  week; raise a blocker if unresolved for two hours.
- Hold a 20-minute cross-explanation before the defense: any member may be
  questioned on any project component.

## Report budget (target 26 pages)

| Content | Pages | Owner |
|---|---:|---|
| Introduction, conclusion, references | 3 | Member 4 |
| Mathematics and ECDSA | 6 | Member 1 |
| Edwards curves and EdDSA | 5 | Member 2 |
| Blockchain and evaluation | 6 | Member 3 |
| Security analysis | 6 | Member 4 |

## Oral allocation

Target 15–20 minutes total: members 1, 2, 3, 4 speak in that order, for 4–5
minutes each. Confirm whether the supervisor expects individual or group
grading and presentation language.
