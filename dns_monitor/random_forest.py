"""Random forest: many decision trees that vote. Plain Python, no machine learning library.

How it learns, for each tree:
  1. take a random sample of the teaching examples, the same size, with repeats allowed
  2. at each question, let the tree look at only some of the clues, picked at random
So the trees are all a little different. How it answers: every tree votes, and the majority wins.

The same class does both jobs in the tool: the High / Medium / Low level, and the AI tunnelling
detector.
"""
import math
import random
from bisect import bisect_left
from collections import Counter

from dns_monitor.decision_tree import PLAIN_NAMES, CARTDecisionTree
from dns_monitor.matching import PRIORITY_ORDER

# For the "What if" hint of a level. These clues are whole numbers.
WHOLE_NUMBERS = {"repeated_count", "distinct_subdomains", "indicator_confidence"}
# These two only say "it is on the list", so changing them is not a useful hint.
LIST_FLAGS = {"exact_match", "suffix_match"}


def most_voted(votes):
    """The level with the most votes. A draw goes to the more urgent level."""
    return min(votes, key=lambda level: (-votes[level], PRIORITY_ORDER.get(level, 99)))


def votes_in_words(votes, total):
    """For example "96 of 101 trees said High, 5 said Medium"."""
    order = sorted(votes, key=lambda level: (-votes[level], PRIORITY_ORDER.get(level, 99)))
    words = f"{votes[order[0]]} of {total} trees said {order[0]}"
    return words + "".join(f", {votes[level]} said {level}" for level in order[1:])


def _ranges(node, clue, values, low, high, found):
    """Which answer does a tree give for each value of one clue, with the other clues fixed?

    Adds (answer, above, at most) to "found".
    """
    if node.is_leaf:
        found.append((node.prediction, low, high))
    elif node.feature != clue:
        child = node.left if values[node.feature] <= node.threshold else node.right
        _ranges(child, clue, values, low, high, found)
    else:
        if low < node.threshold:
            _ranges(node.left, clue, values, low, min(high, node.threshold), found)
        if high > node.threshold:
            _ranges(node.right, clue, values, max(low, node.threshold), high, found)


class RandomForest:
    def __init__(self, feature_names, n_trees=101, max_features=2, max_depth=4,
                 min_samples_leaf=5, seed=0):
        if n_trees < 1:
            raise ValueError("n_trees must be at least 1.")
        if not 1 <= max_features <= len(feature_names):
            raise ValueError("max_features must be between 1 and the number of clues.")
        self.feature_names = list(feature_names)
        self.n_trees, self.max_features = int(n_trees), int(max_features)
        self.max_depth, self.min_samples_leaf = int(max_depth), int(min_samples_leaf)
        self.seed = seed
        self.trees = []
        self._seen = {}          # answers already worked out, kept by the clue values

    def fit(self, rows, labels):
        """Teach every tree. The same seed always gives the same forest."""
        rows, labels = list(rows), list(labels)
        if not rows or len(rows) != len(labels):
            raise ValueError("rows and labels must be non-empty and have the same length.")
        rng = random.Random(self.seed)
        self.trees = []
        self._seen = {}
        for _ in range(self.n_trees):
            picked = [rng.randrange(len(rows)) for _ in rows]
            tree = CARTDecisionTree(max_depth=self.max_depth, feature_names=self.feature_names,
                                    min_samples_leaf=self.min_samples_leaf,
                                    max_features=self.max_features, rng=rng)
            self.trees.append(tree.fit([rows[i] for i in picked], [labels[i] for i in picked]))
        return self

    def feature_importance(self):
        """The average, over all trees, of how much each clue helped. Adds up to 1."""
        if not self.trees:
            raise RuntimeError("The forest must be fitted first.")
        shares = [tree.feature_importance() for tree in self.trees]
        return {name: sum(share[name] for share in shares) / len(shares)
                for name in self.feature_names}

    # ------------------------------------------------------------- levels: High, Medium, Low
    def count_votes(self, features):
        """How many trees chose each level."""
        if not self.trees:
            raise RuntimeError("The forest must be fitted first.")
        return Counter(tree._predict_class_from_dict(features) for tree in self.trees)

    def predict(self, rows):
        return [most_voted(self.count_votes(row)) for row in rows]

    def predict_one(self, features):
        """Return the level, the reason, the questions of one tree and a "What if" hint.

        It answers in the same shape as one decision tree, so the rest of the tool can use either.
        """
        key = tuple(float(features.get(name, 0.0)) for name in self.feature_names)
        if key not in self._seen:
            self._seen[key] = self._explain(features)
        answer = self._seen[key]
        return dict(answer, xai_nodes=[dict(node) for node in answer["xai_nodes"]])

    def _explain(self, features):
        votes = self.count_votes(features)
        level = most_voted(votes)
        # Show one tree as an example: the first one that voted for the winning level.
        number, example = next((number, tree) for number, tree in enumerate(self.trees, start=1)
                               if tree._predict_class_from_dict(features) == level)
        _, path, nodes, _, _ = example.trace(features)
        words = votes_in_words(votes, len(self.trees))
        nodes = nodes + [{"node": f"{len(nodes) + 1}. Level", "feature": "priority", "threshold": None,
                          "value": level, "direction": "leaf",
                          "decision": f"This tree says {level}. The forest says {level}.",
                          "alt_branch": ""}]
        return {
            "priority": level,
            "xai_path": (f"Random forest: {words}. Tree {number} as an example: "
                         + " -> ".join(path + [level])),
            "xai_nodes": nodes,
            "counterfactual": self._what_if(features, level),
        }

    def _cuts(self):
        """Every limit that any tree uses, for each clue. Worked out once."""
        if "cuts" not in self._seen:
            self._seen["cuts"] = self._find_cuts()
        return self._seen["cuts"]

    def _find_cuts(self):
        cuts = {name: set() for name in self.feature_names}

        def visit(node):
            if not node.is_leaf:
                cuts[node.feature].add(node.threshold)
                visit(node.left)
                visit(node.right)

        for tree in self.trees:
            visit(tree.root)
        return {name: sorted(values) for name, values in cuts.items()}

    def _what_if(self, features, level):
        """Change one clue at a time. Find the smallest change that lowers the level."""
        if level == "Low":
            return "Already at Low priority. There is no lower level."
        rank = PRIORITY_ORDER[level]
        values = {name: float(features.get(name, 0.0)) for name in self.feature_names}
        best = None                              # (size of the change, clue, new value, new level)
        for clue, cuts in self._cuts().items():
            if not cuts or clue in LIST_FLAGS:
                continue
            found = []
            for tree in self.trees:
                _ranges(tree.root, clue, values, -math.inf, math.inf, found)
            starts, ends = {}, {}
            for answer, low, high in found:
                starts.setdefault(answer, []).append(low)
                ends.setdefault(answer, []).append(high)
            for answer in starts:
                starts[answer].sort()
                ends[answer].sort()
            if clue in WHOLE_NUMBERS:
                tries = range(0, int(cuts[-1]) + 2)
            else:                                # one value inside every gap between two cuts
                tries = ([max(cuts[0] - 0.01, 0.0), cuts[-1] + 0.01]
                         + [(low + high) / 2 for low, high in zip(cuts, cuts[1:])])
            spread = max(cuts[-1] - cuts[0], 1.0)
            # Round first, so the number on the screen is exactly the number that was checked.
            for value in sorted({round(v, 2) for v in tries}, key=lambda v: (abs(v - values[clue]), v)):
                votes = {answer: bisect_left(starts[answer], value) - bisect_left(ends[answer], value)
                         for answer in starts}
                new_level = most_voted(votes)
                if PRIORITY_ORDER[new_level] > rank:
                    size = abs(value - values[clue]) / spread
                    if best is None or size < best[0]:
                        best = (size, clue, value, new_level)
                    break
        if best is None:
            return f"It stays {level} unless several clues change at the same time."
        _, clue, value, new_level = best
        return (f"What-If: If {PLAIN_NAMES.get(clue, clue)} were {value:.2f} "
                f"(now {values[clue]:.2f}), priority would drop from {level} to {new_level}.")

    def to_dict(self):
        return {"n_trees": self.n_trees, "max_features": self.max_features,
                "max_depth": self.max_depth, "min_samples_leaf": self.min_samples_leaf,
                "seed": self.seed, "feature_names": self.feature_names,
                "trees": [tree.to_dict() for tree in self.trees]}

    @classmethod
    def from_dict(cls, data):
        forest = cls(data["feature_names"], data["n_trees"], data["max_features"],
                     data["max_depth"], data["min_samples_leaf"], data["seed"])
        forest.trees = [CARTDecisionTree.from_dict(item) for item in data["trees"]]
        if len(forest.trees) != forest.n_trees:
            raise ValueError("The saved forest does not have the right number of trees.")
        return forest
