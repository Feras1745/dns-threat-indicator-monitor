"""Write the synthetic labelled DNS benchmark to data/benchmark/ (fake data only, offline).

The data is built by dns_monitor/benchmark.py. The same seed always gives the same files.

    python scripts/generate_benchmark.py
    python scripts/generate_benchmark.py --seed 7 --devices 60
"""
import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dns_monitor import benchmark  # noqa: E402

BENCHMARK_DIR = ROOT_DIR / "data" / "benchmark"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=benchmark.SEED)
    parser.add_argument("--devices", type=int, default=benchmark.DEVICE_COUNT)
    args = parser.parse_args()
    summary = benchmark.write_benchmark(BENCHMARK_DIR, args.seed, args.devices)
    print(f"Wrote {summary['dns_rows']} DNS rows for {summary['devices']} devices "
          f"and {summary['labelled_entities']} labelled entities to {summary['folder']}")


if __name__ == "__main__":
    main()
