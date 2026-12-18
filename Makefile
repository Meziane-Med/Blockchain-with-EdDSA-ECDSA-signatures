.PHONY: setup test lint bench

setup:
	python -m pip install -r requirements.txt

test:
	python -m pytest -q

lint:
	ruff check .

bench:
	python -m benchmarks.bench_schemes
	python -m benchmarks.bench_block_validation
