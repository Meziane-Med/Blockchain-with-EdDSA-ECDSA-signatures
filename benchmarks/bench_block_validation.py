"""Measure chain validation throughput using the development-only dummy scheme.

The dummy scheme keeps this benchmark independent of the unfinished production
schemes. It is not suitable for security or production use.
"""

import argparse
import csv
import os
import platform
import statistics
import sys
import time
from pathlib import Path

os.environ.setdefault("ALLOW_DUMMY", "1")

from chain.blockchain import Blockchain
from chain.schemes import SCHEMES
from chain.transaction import Transaction

TRANSACTION_COUNTS = (100, 500, 1000)
OUTPUT_DIRECTORY = Path(__file__).parent / "results"


def _positive_int(value: str) -> int:
    """Parse a positive integer argument."""
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _chain_with_transactions(count: int) -> Blockchain:
    """Build and validate a chain containing ``count`` signed dummy transfers."""
    scheme = SCHEMES.get("dummy")
    if scheme is None:
        raise RuntimeError(
            "The dummy scheme is unavailable; run this development benchmark "
            "with ALLOW_DUMMY unset or set to 1."
        )

    secret_key, public_key = scheme.keygen(b"block-validation-benchmark".ljust(32, b"\0"))
    recipient_secret, recipient_key = scheme.keygen(
        b"block-validation-recipient".ljust(32, b"\0")
    )
    del recipient_secret

    transactions = []
    for nonce in range(count):
        transaction = Transaction(
            sender=public_key.hex(),
            recipient=recipient_key.hex(),
            amount=1,
            account_nonce=nonce,
            timestamp=nonce + 1,
            scheme_type="dummy",
        )
        transaction.sign_with(secret_key)
        transactions.append(transaction)

    chain = Blockchain({public_key.hex(): count}, difficulty_bits=0)
    chain.add_block(transactions)
    return chain


def _measure_validation(count: int, iterations: int) -> dict[str, int | float]:
    """Return median validation time and corresponding transaction throughput."""
    chain = _chain_with_transactions(count)
    if not chain.validate_chain():
        raise RuntimeError(f"Generated chain with {count} transactions is invalid")

    samples = []
    for _ in range(iterations):
        started = time.perf_counter_ns()
        is_valid = chain.validate_chain()
        samples.append(time.perf_counter_ns() - started)
        if not is_valid:
            raise RuntimeError(f"Chain with {count} transactions failed validation")

    median_ns = statistics.median(samples)
    return {
        "transaction_count": count,
        "iterations": iterations,
        "median_validation_ns": median_ns,
        "transactions_per_second": count * 1_000_000_000 / median_ns,
    }


def _write_results(
    results: list[dict[str, int | float]], output_directory: Path
) -> None:
    """Write benchmark measurements and a throughput plot."""
    output_directory.mkdir(parents=True, exist_ok=True)
    csv_path = output_directory / "block_validation.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)

    import matplotlib.pyplot as plt

    figure, axis = plt.subplots()
    counts = [int(result["transaction_count"]) for result in results]
    rates = [float(result["transactions_per_second"]) for result in results]
    axis.plot(counts, rates, marker="o")
    axis.set(
        title="Blockchain validation throughput (dummy signatures)",
        xlabel="Transactions in one block",
        ylabel="Transactions per second",
    )
    axis.grid(True, alpha=0.3)
    figure.tight_layout()
    figure.savefig(output_directory / "block_validation.png", dpi=150)
    plt.close(figure)
    print(f"Wrote {csv_path}")
    print(f"Wrote {output_directory / 'block_validation.png'}")


def main(argv: list[str] | None = None) -> None:
    """Benchmark chain validation at 100, 500, and 1000 transactions."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--iterations",
        type=_positive_int,
        default=5,
        help="number of validation runs per transaction count (default: 5)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=OUTPUT_DIRECTORY,
        help=f"directory for CSV and plot output (default: {OUTPUT_DIRECTORY})",
    )
    args = parser.parse_args(argv)

    results = [
        _measure_validation(count, args.iterations) for count in TRANSACTION_COUNTS
    ]
    _write_results(results, args.output_dir)
    print(f"Python: {sys.version.split()[0]} ({platform.platform()})")
    for result in results:
        print(
            f"{result['transaction_count']} transactions: "
            f"{result['transactions_per_second']:.2f} tx/s "
            f"(median {result['median_validation_ns'] / 1_000_000:.3f} ms)"
        )


if __name__ == "__main__":
    main()
