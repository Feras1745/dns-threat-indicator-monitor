import random
import re

import pytest

from dns_monitor import tunnelling
from dns_monitor.decision_tree import FEATURE_NAMES, PLAIN_NAMES
from dns_monitor.matching import PRIORITY_ORDER
from dns_monitor.model import load_forest
from dns_monitor.random_forest import RandomForest, most_voted, votes_in_words

CLUES = ["name_count", "avg_length", "avg_entropy"]


def examples():
    """20 normal cases with short names, 20 tunnelling cases with long names."""
    rows = [{"name_count": 5.0 + i % 7, "avg_length": 3.0 + i % 5, "avg_entropy": 1.0 + i % 3}
            for i in range(20)]
    rows += [{"name_count": 8.0 + i % 9, "avg_length": 25.0 + i % 8, "avg_entropy": 3.4 + i % 3 / 10}
             for i in range(20)]
    return rows, [tunnelling.NORMAL] * 20 + [tunnelling.ATTACK] * 20


def small_forest(seed=1):
    return RandomForest(CLUES, n_trees=11, max_features=1, seed=seed).fit(*examples())


def test_the_majority_of_trees_decides():
    forest = small_forest()
    flagged, votes = tunnelling.vote(forest, {"name_count": 10, "avg_length": 30, "avg_entropy": 3.5})
    assert flagged and votes > 5
    flagged, votes = tunnelling.vote(forest, {"name_count": 6, "avg_length": 4, "avg_entropy": 1.5})
    assert not flagged and votes <= 5


def test_the_same_seed_gives_the_same_forest_and_the_trees_differ():
    forest = small_forest()
    assert forest.to_dict() == small_forest().to_dict()
    assert len({str(tree.to_dict()) for tree in forest.trees}) > 1


def test_saving_and_loading_keeps_every_vote():
    forest = small_forest()
    again = RandomForest.from_dict(forest.to_dict())
    for row in examples()[0]:
        assert tunnelling.vote(again, row) == tunnelling.vote(forest, row)


def test_importance_adds_up_to_one():
    assert sum(small_forest().feature_importance().values()) == pytest.approx(1.0)


def test_bad_settings_are_refused():
    with pytest.raises(ValueError):
        RandomForest(CLUES, n_trees=0)
    with pytest.raises(ValueError):
        RandomForest(CLUES, max_features=4)
    with pytest.raises(ValueError):
        RandomForest(CLUES).fit([], [])


# ---------------------------------------------------------------- levels: High, Medium, Low
def some_findings(how_many=300, seed=5):
    """Made-up clue values like the ones a finding has."""
    rng = random.Random(seed)
    for _ in range(how_many):
        yield {"exact_match": rng.choice([0, 0, 0, 1]), "suffix_match": rng.choice([0, 0, 0, 1]),
               "repeated_count": rng.randint(1, 200), "distinct_subdomains": rng.choice([0, rng.randint(5, 80)]),
               "inter_arrival_cv": rng.random() * 1.5, "indicator_confidence": rng.choice([0, 1, 2, 3]),
               "nxdomain_ratio": rng.choice([0, 1, rng.random()])}


def test_a_draw_goes_to_the_more_urgent_level():
    assert most_voted({"Low": 50, "High": 50, "Medium": 1}) == "High"
    assert most_voted({"Low": 3, "Medium": 3}) == "Medium"
    assert votes_in_words({"Low": 5, "High": 96}, 101) == "96 of 101 trees said High, 5 said Low"


def test_the_saved_level_forest_explains_its_answer():
    forest = load_forest()
    assert len(forest.trees) == 101 and forest.feature_names == FEATURE_NAMES
    values = {name: 0.0 for name in FEATURE_NAMES} | {"exact_match": 1.0, "indicator_confidence": 3.0}
    answer = forest.predict_one(values)
    votes = forest.count_votes(values)
    assert sum(votes.values()) == 101 and answer["priority"] == most_voted(votes) == "High"
    assert answer["xai_path"].startswith(f"Random forest: {votes['High']} of 101 trees said High")
    assert answer["xai_nodes"][-1]["value"] == "High"


def test_every_what_if_hint_of_the_forest_is_true():
    forest = load_forest()
    code = {plain: name for name, plain in PLAIN_NAMES.items()}
    checked = 0
    for values in some_findings():
        hint = forest.predict_one(values)["counterfactual"]
        found = re.match(r"What-If: If (.+) were ([\d.]+) \(now [\d.]+\), "
                         r"priority would drop from (\w+) to (\w+)\.", hint)
        if found:
            name, value, before, after = found.groups()
            assert forest.predict([values | {code[name]: float(value)}]) == [after]
            assert PRIORITY_ORDER[after] > PRIORITY_ORDER[before]
            checked += 1
    assert checked > 50
