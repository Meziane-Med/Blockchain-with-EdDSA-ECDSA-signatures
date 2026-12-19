# Recorded benchmark run

- Date: 2026-12-19
- Python: 3.14.5
- OS: Windows 11, build 10.0.26300
- CPU: Intel Core i7-10510U @ 1.80 GHz
- Iterations: 20 per operation and per chain size; reported timings are medians

Reproduce from the repository root with:

```powershell
python -m benchmarks.bench_schemes --iterations 20
python -m benchmarks.bench_block_validation --iterations 20
```

The chain benchmark uses the development-only dummy signature scheme and zero
mining difficulty. Its throughput is not a production-security measurement.
