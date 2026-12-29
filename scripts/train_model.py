"""Train the level models on the synthetic benchmark and save them in data/model/.

decision_tree.json holds one tree, level_forest.json holds the random forest. The dashboard
loads these files. Each file holds the model and the facts about how it was made
(seed, number of devices, CV cut-off, date), so anyone can check it.

    python scripts/train_model.py
"""
import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dns_monitor import benchmark  # noqa: E402
from dns_monitor.model import (FOREST_CLUES, FOREST_PATH, FOREST_SEED, MODEL_PATH,  # noqa: E402
                               save_forest, save_model, train_default_models)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=benchmark.SEED)
    parser.add_argument("--devices", type=int, default=benchmark.DEVICE_COUNT)
    args = parser.parse_args()
    tree, forest, metadata = train_default_models(args.seed, args.devices)
    save_model(tree, MODEL_PATH, metadata)
    save_forest(forest, FOREST_PATH, dict(metadata, trees=forest.n_trees, clues_per_question=FOREST_CLUES,
                                          forest_seed=FOREST_SEED))
    print(f"Saved the tree to {MODEL_PATH}")
    print(f"Saved the forest ({forest.n_trees} trees) to {FOREST_PATH}")
    for key, value in metadata.items():
        print(f"  {key}: {value}")
    print("Feature importance:")
    for name, share in sorted(tree.feature_importance().items(), key=lambda item: -item[1]):
        print(f"  {name}: {share:.3f}")


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        raise SystemExit(f"Error: {error}")
