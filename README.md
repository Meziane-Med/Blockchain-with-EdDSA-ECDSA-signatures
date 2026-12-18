# Blockchain with EdDSA and ECDSA signatures

[![CI](https://github.com/Meziane-Med/Blockchain-with-EdDSA-ECDSA-signatures/actions/workflows/ci.yml/badge.svg)](https://github.com/Meziane-Med/Blockchain-with-EdDSA-ECDSA-signatures/actions/workflows/ci.yml)

A four-member ARMO project (M1 Information Systems Security) studying a blockchain whose transactions use EdDSA (Ed25519) and ECDSA (secp256k1). This repository is a project scaffold: real cryptography and curve arithmetic are intentionally unimplemented. The development-only dummy scheme is insecure and must never be used for security.

## Quick start

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
```

## Start here

| Member | Assignment | Branch |
|---|---|---|
| 1 | [ECDSA and math foundations](docs/tasks/member1_ecdsa.md) | `ecdsa` |
| 2 | [EdDSA and Edwards curves](docs/tasks/member2_eddsa.md) | `eddsa` |
| 3 | [Blockchain, benchmarks, and CI](docs/tasks/member3_chain.md) | `chain` |
| 4 | [Security, vectors, and report integration](docs/tasks/member4_security.md) | `security` |

## Project documentation

- [Project brief](docs/PROJECT_BRIEF.md)
- [Team plan](docs/TEAM_PLAN.md)
- [Architecture and encodings](docs/ARCHITECTURE.md)
- [Pending decisions](docs/DECISIONS.md)
- [Report skeleton](report/main.tex)

Run `make test`, `make lint`, or `make bench` for the corresponding workflow.
The benchmark commands write CSV measurements and PNG plots to
`benchmarks/results/`. Chain validation benchmarking uses the insecure
development-only dummy signature scheme to isolate ledger validation; it is
not suitable for security or production use. Use
`python -m benchmarks.bench_schemes --iterations 100` or
`python -m benchmarks.bench_block_validation --iterations 5` to choose sample
counts. Issues can be previewed with `python scripts/create_issues.py --dry-run`;
actual issue creation requires an authenticated GitHub CLI (`gh auth login`).
