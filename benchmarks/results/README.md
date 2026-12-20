# Recorded benchmark run

- Date: 2026-12-20
- Commit measured: `08709cd` (EdDSA in extended coordinates)
- Python: 3.13.2 (64-bit)
- OS: Windows 11, build 10.0.26300
- CPU: 12th Gen Intel Core i5-1245U
- Iterations: 20 per operation and per chain size; reported timings are medians

Every file in this folder (ECDSA, EdDSA, dummy and chain validation) comes
from this one session on this one machine. In the same session, the base
commit `401526e` (affine EdDSA) was also measured for comparison: EdDSA
keygen 22.27 ms, sign 43.73 ms and verify 46.52 ms. Those files are not
stored here.

Reproduce from the repository root with:

```powershell
python -m benchmarks.bench_schemes --iterations 20
python -m benchmarks.bench_block_validation --iterations 20
```

The chain benchmark uses the development-only dummy signature scheme and zero
mining difficulty. Its throughput is not a production-security measurement.
