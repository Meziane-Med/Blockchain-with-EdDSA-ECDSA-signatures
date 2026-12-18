"""Measure key generation, signing, and verification for registered schemes.

The opt-in dummy scheme is included for development measurements only; its
results are not representative of a secure signature scheme.
"""

import argparse
import csv
import os
import statistics
import time
from pathlib import Path

os.environ.setdefault("ALLOW_DUMMY", "1")

from chain.schemes import SCHEMES

OUTPUT_DIRECTORY = Path(__file__).parent / "results"
MESSAGE = b"ARMO signature scheme benchmark"


def _positive_int(value: str) -> int:
    """Parse a positive integer argument."""
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _measure(operation, iterations: int) -> int:
    """Return the median runtime of one operation in nanoseconds."""
    samples = []
    for _ in range(iterations):
        started = time.perf_counter_ns()
        operation()
        samples.append(time.perf_counter_ns() - started)
    return int(statistics.median(samples))


def _scheme_results(iterations: int) -> list[dict[str, int | str]]:
    """Measure implemented schemes and record explicit rows for unfinished ones."""
    results = []
    for name, scheme in sorted(SCHEMES.items()):
        key_sizes = {
            "public_key_bytes": scheme.PUBLIC_KEY_SIZE,
            "signature_bytes": scheme.SIGNATURE_SIZE,
        }

        def append_unavailable(metric: str, note: str) -> None:
            results.append(
                {
                    "scheme": name,
                    "metric": metric,
                    "iterations": iterations,
                    "median_ns": "",
                    **key_sizes,
                    "status": "unavailable",
                    "note": note,
                }
            )

        def append_measured(metric: str, median_ns: int) -> None:
            results.append(
                {
                    "scheme": name,
                    "metric": metric,
                    "iterations": iterations,
                    "median_ns": median_ns,
                    **key_sizes,
                    "status": "measured",
                    "note": "",
                }
            )

        try:
            private_key, public_key = scheme.keygen()
        except NotImplementedError as exc:
            note = str(exc) or "scheme implementation is not available"
            for metric in ("keygen", "sign", "verify"):
                append_unavailable(metric, note)
            continue

        append_measured("keygen", _measure(scheme.keygen, iterations))

        try:
            signature = scheme.sign(MESSAGE, private_key)
        except NotImplementedError as exc:
            note = str(exc) or "scheme implementation is not available"
            append_unavailable("sign", note)
            append_unavailable("verify", note)
            continue

        try:
            sign_ns = _measure(lambda: scheme.sign(MESSAGE, private_key), iterations)
        except NotImplementedError as exc:
            note = str(exc) or "scheme implementation is not available"
            append_unavailable("sign", note)
            append_unavailable("verify", note)
            continue
        append_measured("sign", sign_ns)

        try:
            signature_is_valid = scheme.verify(MESSAGE, signature, public_key)
        except NotImplementedError as exc:
            append_unavailable(
                "verify", str(exc) or "scheme implementation is not available"
            )
            continue
        if not signature_is_valid:
            raise RuntimeError(f"{name} produced a signature that did not verify")

        try:
            verify_ns = _measure(
                lambda: scheme.verify(MESSAGE, signature, public_key), iterations
            )
        except NotImplementedError as exc:
            append_unavailable(
                "verify", str(exc) or "scheme implementation is not available"
            )
            continue
        append_measured("verify", verify_ns)
    return results


def _write_results(
    results: list[dict[str, int | str]], output_directory: Path
) -> None:
    """Write benchmark measurements and timing plots."""
    output_directory.mkdir(parents=True, exist_ok=True)
    csv_path = output_directory / "scheme_benchmarks.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)

    import matplotlib.pyplot as plt

    measured = [row for row in results if row["status"] == "measured"]
    figure, axes = plt.subplots(1, 3, figsize=(12, 4))
    for axis, metric in zip(axes, ("keygen", "sign", "verify")):
        metric_rows = [row for row in measured if row["metric"] == metric]
        axis.bar(
            [str(row["scheme"]) for row in metric_rows],
            [int(row["median_ns"]) / 1_000_000 for row in metric_rows],
        )
        axis.set_title(metric.capitalize())
        axis.set_ylabel("Median milliseconds")
        axis.tick_params(axis="x", rotation=30)
    figure.suptitle("Signature scheme timings (dummy scheme is insecure)")
    figure.tight_layout()
    figure.savefig(output_directory / "scheme_benchmarks.png", dpi=150)
    plt.close(figure)
    print(f"Wrote {csv_path}")
    print(f"Wrote {output_directory / 'scheme_benchmarks.png'}")


def main(argv: list[str] | None = None) -> None:
    """Measure registered signature schemes and save CSV and plot outputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--iterations",
        type=_positive_int,
        default=100,
        help="number of samples per metric (default: 100)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=OUTPUT_DIRECTORY,
        help=f"directory for CSV and plot output (default: {OUTPUT_DIRECTORY})",
    )
    args = parser.parse_args(argv)

    results = _scheme_results(args.iterations)
    _write_results(results, args.output_dir)
    for result in results:
        if result["status"] == "measured":
            print(
                f"{result['scheme']} {result['metric']}: "
                f"{int(result['median_ns']) / 1_000_000:.4f} ms "
                f"({result['public_key_bytes']} B public key, "
                f"{result['signature_bytes']} B signature)"
            )
        else:
            print(f"{result['scheme']} {result['metric']}: unavailable ({result['note']})")


if __name__ == "__main__":
    main()
