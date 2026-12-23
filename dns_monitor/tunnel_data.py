"""Made-up, labelled DNS data for training and testing the tunnelling detector.

Only .test and .example names and RFC 5737 documentation addresses are used. Nothing is
looked up or contacted. The same seed always gives the same rows.

The data is made hard on purpose. Some safe services use long, random-looking names, and
some attacks use short pieces, very few names or ordinary words.

One change was made after the first test: in the first version no safe service asked for
more than 20 different names in a day, so a plain name count looked perfect. Two busy safe
services were added, which makes the test harder. A second change stopped the tree from
learning a rule from fewer than five examples. A third added a tunnel on a regular timer,
which was planned but missing. The final test moved to a new seed each time.
"""
import random
from datetime import datetime, timedelta

import pandas as pd

from dns_monitor.benchmark import device_addresses

BASE_TIME = datetime(2026, 12, 1, 8, 0, 0)
DAY_SECONDS = 8 * 3600
DEVICES = 240
DEVELOPMENT_SEED = 42      # used for training and for choosing the clues
FINAL_TEST_SEED = 2029     # new data that plays no part in any choice

HEX = "0123456789abcdef"
BASE32 = "abcdefghijklmnopqrstuvwxyz234567"
WORDS = [
    "red", "blue", "green", "river", "stone", "cloud", "tiger", "lamp", "north", "south",
    "apple", "paper", "garden", "window", "silver", "orange", "market", "summer", "winter",
    "forest", "bridge", "planet", "rocket", "coffee", "table", "music", "happy", "light",
    "ocean", "candle", "mirror", "pencil", "yellow", "purple", "harbor", "meadow",
]
SERVICE_WORDS = [
    "www", "mail", "api", "img", "static", "cdn", "login", "news", "shop", "help", "docs",
    "video", "files", "search", "portal", "status", "blog", "app", "media", "secure",
    "images", "download", "support", "account", "mobile", "assets",
]

# name: (is_attack, share of devices, main domains)
SCENARIOS = {
    "fast_tunnel": (1, 0.15, ["exfil-tunnel.test", "data-pipe.test"]),
    "slow_tunnel": (1, 0.15, ["slow-drip.test", "quiet-sync.test"]),
    "short_piece_tunnel": (1, 0.10, ["tiny-bits.test", "small-parts.test"]),
    "few_names_tunnel": (1, 0.10, ["rare-call.test", "once-a-while.test"]),
    "word_tunnel": (1, 0.08, ["plain-talk.test", "story-time.test"]),
    "timer_tunnel": (1, 0.08, ["tick-tock.test", "steady-leak.test"]),
    "service_names": (0, 0.40, ["big-site.example", "company.example"]),
    "numbered_cdn": (0, 0.35, ["cdn-assets.example", "edge-net.example"]),
    "random_name_cdn": (0, 0.25, ["content-hash.example", "object-store.example"]),
    "security_lookup": (0, 0.15, ["file-reputation.example", "scan-lookup.example"]),
    "numbered_timer": (0, 0.15, ["sensor-farm.example", "node-check.example"]),
    "word_pairs": (0, 0.20, ["product-pages.example", "team-spaces.example"]),
    "mistyped_names": (0, 0.20, ["corp-intranet.example", "office-lan.example"]),
    "busy_numbered_cdn": (0, 0.12, ["video-cdn.example", "tile-maps.example"]),
    "busy_random_cdn": (0, 0.08, ["photo-store.example", "cache-nodes.example"]),
}


def _text(rng, alphabet, shortest, longest):
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(shortest, longest)))


def _times(rng, count, gap_low, gap_high, start_low=0, start_high=3600):
    """Return up to `count` times inside the day, with random gaps."""
    now, times = rng.randint(start_low, start_high), []
    for _ in range(count):
        if now >= DAY_SECONDS:
            break
        times.append(now)
        now += rng.randint(gap_low, gap_high)
    return times


def _scenario_names(rng, scenario):
    """Return [(seconds, hidden part)] for one device and one scenario."""
    if scenario == "fast_tunnel":
        alphabet = rng.choice([HEX, BASE32])
        return [(t, _text(rng, alphabet, 20, 50))
                for t in _times(rng, rng.randint(10, 60), 1, 10, 0, 20000)]
    if scenario == "slow_tunnel":
        alphabet = rng.choice([HEX, BASE32])
        return [(t, _text(rng, alphabet, 16, 50)) for t in _times(rng, rng.randint(10, 40), 120, 900)]
    if scenario == "short_piece_tunnel":
        return [(t, _text(rng, HEX, 8, 12)) for t in _times(rng, rng.randint(8, 30), 20, 300)]
    if scenario == "few_names_tunnel":
        return [(t, _text(rng, BASE32, 30, 60)) for t in _times(rng, rng.randint(5, 8), 300, 1800)]
    if scenario == "word_tunnel":
        return [(t, "-".join(rng.choice(WORDS) for _ in range(3)))
                for t in _times(rng, rng.randint(10, 40), 30, 600)]
    if scenario == "timer_tunnel":
        alphabet = rng.choice([HEX, BASE32])
        period = rng.choice([60, 300, 600])
        return [(t, _text(rng, alphabet, 8, 40))
                for t in _times(rng, rng.randint(8, 30), period - 2, period + 2)]
    if scenario == "service_names":
        names = rng.sample(SERVICE_WORDS, rng.randint(5, 12))
        return [(rng.randint(0, DAY_SECONDS - 1), name) for name in names]
    if scenario == "numbered_cdn":
        prefix = rng.choice(["edge", "static", "img", "node"])
        times = _times(rng, rng.randint(5, 15), 3, 12, 0, 25000)
        return [(t, f"{prefix}{number}") for number, t in enumerate(times)]
    if scenario == "random_name_cdn":
        alphabet = rng.choice([HEX, BASE32])
        gaps = rng.choice([(1, 15), (60, 900)])
        return [(t, _text(rng, alphabet, 8, 16))
                for t in _times(rng, rng.randint(5, 20), gaps[0], gaps[1], 0, 14000)]
    if scenario == "security_lookup":
        return [(t, _text(rng, HEX, 30, 50)) for t in _times(rng, rng.randint(5, 20), 30, 1200)]
    if scenario == "numbered_timer":
        period = rng.choice([60, 120, 300, 600])
        return [(t, f"sensor{number:02d}") for number, t in
                enumerate(_times(rng, rng.randint(5, 20), period - 2, period + 2))]
    if scenario == "word_pairs":
        return [(t, f"{rng.choice(WORDS)}-{rng.choice(WORDS)}")
                for t in _times(rng, rng.randint(5, 12), 20, 1500, 0, 14000)]
    if scenario == "mistyped_names":
        times = _times(rng, rng.randint(5, 9), 2, 40, 0, 25000)
        return [(t, f"{rng.choice(SERVICE_WORDS)}{rng.randint(1, 9)}") for t in times]
    if scenario == "busy_numbered_cdn":
        prefix = rng.choice(["seg", "tile", "chunk", "cache"])
        times = _times(rng, rng.randint(25, 120), 1, 30, 0, 14000)
        return [(t, f"{prefix}{number}") for number, t in enumerate(times)]
    if scenario == "busy_random_cdn":
        alphabet = rng.choice([HEX, BASE32])
        return [(t, _text(rng, alphabet, 8, 16))
                for t in _times(rng, rng.randint(25, 80), 1, 60, 0, 14000)]
    raise ValueError(f"Unknown scenario '{scenario}'.")


def generate(seed=DEVELOPMENT_SEED, device_count=DEVICES):
    """Return (log rows, truth rows).

    A log row is (timestamp, client_ip, queried_domain, query_type, response_code).
    A truth row is (client_ip, main_domain, scenario, is_attack).
    """
    rng = random.Random(seed)
    log_rows, truth = [], []
    for ip in device_addresses(device_count):
        for scenario, (is_attack, chance, parents) in SCENARIOS.items():
            if rng.random() >= chance:
                continue
            parent = rng.choice(parents)
            names = _scenario_names(rng, scenario)
            # A group needs at least five different names before the detector looks at it.
            if len({name for _, name in names}) < 5:
                continue
            answer = "NXDOMAIN" if scenario == "mistyped_names" else "NOERROR"
            for seconds, name in names:
                stamp = (BASE_TIME + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")
                log_rows.append((stamp, ip, f"{name}.{parent}", "A", answer))
            truth.append((ip, parent, scenario, is_attack))
    log_rows.sort(key=lambda row: row[0])
    return log_rows, truth


def as_log_table(log_rows):
    """Turn generated rows into the same table that load_logs() returns."""
    table = pd.DataFrame(log_rows, columns=["timestamp", "client_ip", "queried_domain",
                                            "query_type", "response_code"])
    table["timestamp"] = pd.to_datetime(table["timestamp"])
    table["clean_domain"] = table["queried_domain"]
    table.insert(0, "row_no", range(2, len(table) + 2))
    return table
