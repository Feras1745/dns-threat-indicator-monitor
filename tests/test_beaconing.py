from datetime import datetime, timedelta

import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.beaconing import (
    compute_group_cv_map,
    compute_inter_arrival_cv,
    detect_beaconing,
)

START = datetime(2026, 12, 1, 10, 0, 0)


def make_logs(seconds, client="198.51.100.10", domain="beacon.test"):
    return pd.DataFrame(
        {
            "row_no": range(2, len(seconds) + 2),
            "timestamp": [START + timedelta(seconds=s) for s in seconds],
            "client_ip": client,
            "clean_domain": domain,
            "response_code": "NOERROR",
        }
    )


def test_regular_robotic_timing_low_cv_flags_beaconing():
    # Regular ~60s robotic beacon with tiny jitter
    logs = make_logs([0, 60, 121, 180, 241, 300])
    result = detect_beaconing(logs, min_queries=5, cv_threshold=0.25)
    assert list(result.columns) == FINDING_COLUMNS
    assert len(result) == 1
    assert result.loc[0, "method"] == "beaconing"
    assert result.loc[0, "count"] == 6
    assert "CV=" in result.loc[0, "explanation"]
    assert result.loc[0, "explanation"].endswith("Review needed; this is not proof of compromise.")


def test_irregular_human_browsing_high_cv_not_flagged():
    # Irregular human browsing gaps: 2s, 145s, 4s, 320s, 11s
    logs = make_logs([0, 2, 147, 151, 471, 482], domain="portal.example")
    cv_map = compute_group_cv_map(logs, min_queries=5)
    assert cv_map[("198.51.100.10", "portal.example")] > 0.8
    assert detect_beaconing(logs, min_queries=5, cv_threshold=0.25).empty


def test_too_few_queries_ignored():
    logs = make_logs([0, 60, 120, 180])  # only 4 queries (< 5 default)
    assert compute_group_cv_map(logs, min_queries=5) == {}
    assert detect_beaconing(logs, min_queries=5).empty


def test_zero_mean_gap_handled_safely_without_division_by_zero():
    assert compute_inter_arrival_cv([0.0, 0.0, 0.0, 0.0]) == 0.0
    logs = make_logs([0, 0, 0, 0, 0], domain="burst.test")
    result = detect_beaconing(logs, min_queries=5, cv_threshold=0.25)
    assert len(result) == 1
    assert "CV=0.000" in result.loc[0, "explanation"]


def test_invalid_beaconing_settings_raise():
    logs = make_logs([0, 10, 20, 30, 40])
    with pytest.raises(ValueError):
        detect_beaconing(logs, min_queries=1)
    with pytest.raises(ValueError):
        detect_beaconing(logs, cv_threshold=-0.1)
