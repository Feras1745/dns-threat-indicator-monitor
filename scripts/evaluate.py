"""Run the honest evaluation and write data/eval_results.json.

It makes a fresh synthetic benchmark, splits the devices at random into train and test
several times, and compares the fixed rules with the decision tree on the test devices.
Every number in the output file comes from this run. Nothing is typed in.

    python scripts/evaluate.py
"""
import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dns_monitor import benchmark  # noqa: E402
from dns_monitor.evaluation import DEFAULT_SEEDS, run_default_evaluation  # noqa: E402

OUTPUT_PATH = ROOT_DIR / "data" / "eval_results.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=benchmark.SEED, help="benchmark seed")
    parser.add_argument("--devices", type=int, default=benchmark.DEVICE_COUNT)
    parser.add_argument("--splits", type=int, default=len(DEFAULT_SEEDS), help="how many random splits")
    args = parser.parse_args()

    results = run_default_evaluation(seeds=tuple(range(1, args.splits + 1)),
                                     benchmark_seed=args.seed, device_count=args.devices)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print(f"Saved {OUTPUT_PATH}")
    for name, label in (("old", "Fixed rules"), ("new", "Decision tree + safety floor")):
        scores = results["overall"][name]
        print(f"{label}: " + ", ".join(
            f"{metric}={scores[metric]['mean']:.3f}+-{scores[metric]['std']:.3f}"
            for metric in ("accuracy", "precision", "recall", "f1", "false_positive_rate")))


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        raise SystemExit(f"Error: {error}")
