import pandas as pd
import pytest

from dns_monitor import benchmark
from dns_monitor.benchmark import SCENARIOS, device_addresses, generate, write_benchmark


def test_the_same_seed_gives_the_same_data_and_another_seed_differs():
    assert generate(seed=3, device_count=12) == generate(seed=3, device_count=12)
    assert generate(seed=3, device_count=12)[0] != generate(seed=4, device_count=12)[0]


def test_only_fictional_names_and_documentation_addresses_are_used():
    logs, indicators, truth = generate(seed=5, device_count=40)
    for _, ip, domain, _, _ in logs:
        assert ip.startswith("192.0.2."), ip
        assert domain.endswith((".test", ".example")), domain
    for row in indicators:
        assert row[0].endswith((".test", ".example"))
    for ip, entity, *_ in truth:
        assert ip.startswith("192.0.2.") and entity.endswith((".test", ".example"))


def test_every_scenario_label_is_known_and_priorities_match_the_labels():
    _, _, truth = generate(seed=6, device_count=60)
    for _, _, scenario, is_malicious, priority in truth:
        assert scenario in SCENARIOS
        assert (is_malicious, priority) == SCENARIOS[scenario]
    assert {row[2] for row in truth} == set(SCENARIOS)       # all ten scenarios appear


def test_harmless_lookalikes_exist_next_to_attacks():
    """The benchmark is only honest if harmless cases can look like attacks."""
    _, _, truth = generate(seed=7, device_count=120)
    names = {row[2] for row in truth}
    assert {"benign_periodic_poll", "benign_mistyped_names", "harmless_cdn_subdomains"} <= names
    assert {"slow_robotic_beaconing", "dns_tunneling"} <= names


def test_noise_settings_can_be_changed_and_unknown_names_are_rejected():
    quiet = generate(seed=8, device_count=30, noise={"beaconing": {"chance": 0.0}})[2]
    assert "slow_robotic_beaconing" not in {row[2] for row in quiet}
    with pytest.raises(ValueError, match="Unknown noise"):
        generate(seed=8, device_count=5, noise={"made_up": {"chance": 1.0}})


def test_device_count_is_limited_to_the_documentation_range():
    assert device_addresses(2) == ["192.0.2.10", "192.0.2.11"]
    with pytest.raises(ValueError):
        device_addresses(0)
    with pytest.raises(ValueError):
        device_addresses(500)


def test_written_files_have_the_expected_columns(tmp_path):
    summary = write_benchmark(tmp_path, seed=2, device_count=10)
    logs = pd.read_csv(tmp_path / "synthetic_dns.csv")
    assert list(logs.columns) == ["timestamp", "client_ip", "queried_domain", "query_type", "response_code"]
    assert len(logs) == summary["dns_rows"]
    assert list(pd.read_csv(tmp_path / "indicators_ti.csv").columns) == [
        "indicator", "description", "source", "confidence", "severity", "date"]
    assert list(pd.read_csv(tmp_path / "ground_truth.csv").columns) == [
        "client_ip", "entity_domain", "scenario", "is_malicious", "expected_priority"]
    assert logs["timestamp"].is_monotonic_increasing


def test_indicator_sources_are_clearly_fake():
    for row in benchmark.INDICATORS_TI:
        assert row[2].startswith("Synthetic"), row
