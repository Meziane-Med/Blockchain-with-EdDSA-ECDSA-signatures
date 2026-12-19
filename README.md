# Blockchain with EdDSA and ECDSA signatures

[![CI](https://github.com/Meziane-Med/Blockchain-with-EdDSA-ECDSA-signatures/actions/workflows/ci.yml/badge.svg)](https://github.com/Meziane-Med/Blockchain-with-EdDSA-ECDSA-signatures/actions/workflows/ci.yml)

A four-member ARMO project (M1 Information Systems Security) implementing an educational blockchain whose transactions use EdDSA (Ed25519) and ECDSA (secp256k1). Both signature schemes and the curve arithmetic are implemented from scratch and tested against RFC vectors and reference libraries. This project is for education only; its Python arithmetic is not constant-time, and the development-only dummy scheme is insecure.

## Quick start

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
python -m ruff check .
```

Python 3.10 or newer is required.

## CLI quick start

Run this PowerShell example from the repository root. Wallets and the chain are
created in a unique temporary directory, not in the repository. The password
is generated for this disposable demo; `--password` is passed as a process
argument, so do not use valuable wallet passwords this way.

```powershell
$repo = (Get-Location).Path
$demo = Join-Path $env:TEMP ('armo-cli-demo-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $demo | Out-Null
$cli = Join-Path $repo 'scripts\cli.py'
$env:ARMO_DEMO_PASSWORD = [guid]::NewGuid().ToString('N')
Push-Location $demo
python $cli --password $env:ARMO_DEMO_PASSWORD wallet new --name alice --scheme ecdsa
python $cli --password $env:ARMO_DEMO_PASSWORD wallet new --name bob --scheme eddsa
python $cli --password $env:ARMO_DEMO_PASSWORD wallet show alice.json
python $cli --chain chain.json chain init --fund alice.json=100 bob.json=100 --difficulty 2
python $cli --chain chain.json --password $env:ARMO_DEMO_PASSWORD send --from alice.json --to bob.json --amount 20
python $cli --chain chain.json --password $env:ARMO_DEMO_PASSWORD send --from bob.json --to alice.json --amount 10
python $cli --chain chain.json chain validate
python $cli --chain chain.json balance
python $cli --chain chain.json chain status
python $cli demo --scheme ecdsa --difficulty 2 --transfers 1
'8' | python $cli
Pop-Location
Remove-Item Env:\ARMO_DEMO_PASSWORD
```

The CLI also supports `wallet show` and a numbered menu when run without
arguments. Wallet JSON files are password-encrypted; the adjacent `.address`
files contain public addresses only.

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

Run the controlled attack demonstrations with:

```powershell
python -m attacks.nonce_reuse
python -m attacks.malleability
python -m attacks.replay
```

Run the benchmarks as Python modules (results are written to
`benchmarks/results/`):

```powershell
python -m benchmarks.bench_schemes --iterations 20
python -m benchmarks.bench_block_validation --iterations 20
```

Block-validation benchmarking uses the insecure development-only dummy
signature scheme to isolate ledger validation; it is not suitable for security
or production use. The checked-in results document the machine and sample
count. Preview project issue setup with
`python scripts/create_issues.py --dry-run`; actual issue creation requires an
authenticated GitHub CLI (`gh auth login`).
