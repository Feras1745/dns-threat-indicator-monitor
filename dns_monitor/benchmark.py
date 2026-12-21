"""Synthetic labelled DNS benchmark. Everything in it is made up and stays offline.

Only RFC 2606 names (.test and .example) and RFC 5737 documentation addresses (192.0.2.x)
are used, so no real domain or device can appear. The same seed always gives the same files.

The data is made hard on purpose. Some harmless devices behave like attackers (a mail
client that polls on a timer, a mistyped name that gets many NXDOMAIN answers), and some
attackers hide (a beacon with a lot of timing jitter, a slow tunnel). A tool that scores
a perfect 1.0 on easy data proves nothing, so the numbers from this data are worth believing.
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

SEED = 42
DEVICE_COUNT = 120
BASE_TIME = datetime(2026, 12, 1, 8, 0, 0)
DAY_SECONDS = 8 * 3600          # every log covers eight hours
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# ---------------------------------------------------------------------------------------
# Noise settings. Change a number here and the whole benchmark changes with it.
#   chance      = share of devices that get the scenario (0.30 means about 3 in 10)
#   jitter      = (smallest, largest) random shift of each beat, as a share of the period.
#                 A jitter of 0.30 means each gap may be 30% longer or shorter than the period.
#   miss_rate   = chance that a beat is skipped (the laptop was asleep)
#   nx_share    = (smallest, largest) share of answers that are NXDOMAIN
# ---------------------------------------------------------------------------------------
NOISE = {
    "benign_poll": {"chance": 0.55, "jitter": (0.02, 0.50), "miss_rate": 0.08, "queries": (8, 25)},
    "benign_cdn": {"chance": 0.50, "subdomains": (4, 9)},
    "benign_updater": {"chance": 0.50, "queries": (5, 8)},
    "benign_typos": {"chance": 0.35, "subdomains": (4, 8), "nx_share": (0.5, 0.9)},
    "beaconing": {"chance": 0.30, "jitter": (0.02, 0.60), "miss_rate": 0.03,
                  "queries": (8, 20), "nx_share": (0.0, 0.25)},
    "tunnelling": {"chance": 0.30, "subdomains": (5, 14), "gap_seconds": (2, 24),
                   "nx_share": (0.55, 1.0)},
    "exact_hit": {"chance": 0.30, "queries": (1, 10)},
    "suffix_hit": {"chance": 0.25, "queries": (1, 6)},
}

# scenario name -> (is_malicious, expected priority an analyst should give)
SCENARIOS = {
    "normal_browsing": (0, "Low"),
    "near_miss_benign": (0, "Low"),
    "benign_periodic_poll": (0, "Low"),
    "harmless_cdn_subdomains": (0, "Low"),
    "harmless_updater_burst": (0, "Low"),
    "benign_mistyped_names": (0, "Low"),
    "slow_robotic_beaconing": (1, "Medium"),
    "dns_tunneling": (1, "High"),
    "exact_indicator_hit": (1, "High"),
    "suffix_indicator_hit": (1, "High"),
}

NORMAL_DOMAINS = [
    "portal.example", "mail.example", "docs.example", "intranet.example", "calendar.example",
    "hr.example", "library.example", "repo.example", "wiki.example", "status.example",
    "helpdesk.example", "learning.example", "news.example", "maps.example",
    "video.example", "search.example",
]
NEAR_MISS_DOMAINS = ["notbad.test", "bad.test.example", "my-malware-c2.example"]
POLL_DOMAINS = ["mail-sync.example", "chat-poll.example", "calendar-sync.example",
                "clock-sync.example", "status-ping.example"]
BEACON_DOMAINS = ["sync-node.test", "telemetry-c2.test", "cloud-check.test",
                  "update-relay.test", "stat-collector.test", "heartbeat-svc.test"]
TUNNEL_PARENTS = ["exfil-tunnel.test", "dga-drop.test", "data-pipe.test"]
POLL_PERIODS = [30, 60, 120, 300, 600]
BEACON_PERIODS = [60, 90, 120, 180, 300, 600]

# (indicator, description, source, confidence, severity, date)
INDICATORS_TI = [
    ("bad.test", "Fictional C2 indicator", "Synthetic Lab Feed A", "High", "High", "2026-11-28"),
    ("malware-c2.example", "Fictional C2 beacon domain", "Synthetic Lab Feed B", "High", "High", "2026-11-29"),
    ("dropper.test", "Fictional payload host", "Synthetic Honeypot", "Medium", "High", "2026-11-30"),
    ("botnet-ctrl.test", "Fictional controller domain", "Synthetic Lab Feed A", "High", "High", "2026-12-01"),
    ("suspect-cdn.test", "Low-confidence watchlist entry", "Synthetic Community Feed", "Low", "Medium", "2026-11-25"),
]
# These are the indicators that the exact and suffix scenarios pick from.
HIT_INDICATORS = [row[0] for row in INDICATORS_TI]


def device_addresses(count=DEVICE_COUNT):
    """Return documentation-range addresses 192.0.2.10, 192.0.2.11, and so on."""
    if not 1 <= count <= 240:
        raise ValueError("The documentation range 192.0.2.10 to 192.0.2.249 holds 1 to 240 devices.")
    return [f"192.0.2.{10 + index}" for index in range(count)]


def _stamp(seconds):
    return (BASE_TIME + timedelta(seconds=int(seconds))).strftime(TIME_FORMAT)


def _settings(noise):
    """Merge a partial noise dictionary over the defaults, without changing either."""
    merged = {name: dict(values) for name, values in NOISE.items()}
    for name, values in (noise or {}).items():
        if name not in merged:
            raise ValueError(f"Unknown noise setting '{name}'.")
        merged[name].update(values)
    return merged


def _timer_beats(rng, count, period, jitter_share, miss_rate, start):
    """Return the times of a timer that is not perfectly steady. Used for beacons and polls."""
    times, now = [], start
    for _ in range(count):
        if now >= DAY_SECONDS:
            break
        times.append(now)
        gap = period * (1 + rng.uniform(-jitter_share, jitter_share))
        if rng.random() < miss_rate:
            gap *= rng.randint(2, 4)           # a skipped beat makes one long gap
        now += max(1, int(round(gap)))
    return times


def generate(seed=SEED, device_count=DEVICE_COUNT, noise=None):
    """Return (log rows, indicator rows, truth rows) as lists of tuples.

    The truth rows are (client_ip, entity_domain, scenario, is_malicious, expected_priority).
    """
    config = _settings(noise)
    rng = random.Random(seed)
    log_rows, truth = [], {}

    def add_truth(ip, entity, scenario):
        is_malicious, priority = SCENARIOS[scenario]
        key = (ip, entity)
        # If one entity is in two scenarios, the dangerous label wins.
        if key not in truth or is_malicious > truth[key][1]:
            truth[key] = (scenario, is_malicious, priority)

    for ip in device_addresses(device_count):
        # --- harmless: normal browsing. Human gaps are random, so CV is high. ---
        for domain in rng.sample(NORMAL_DOMAINS, rng.randint(8, 12)):
            queries = rng.randint(20, 60)
            now = rng.randint(0, 600)
            mean_gap = DAY_SECONDS / queries * rng.uniform(0.6, 1.1)
            for _ in range(queries):
                now += int(rng.expovariate(1 / mean_gap)) + 1
                if now >= DAY_SECONDS:
                    break
                log_rows.append((_stamp(now), ip, domain, "A", "NOERROR"))
            add_truth(ip, domain, "normal_browsing")

        # --- harmless: names that only look like an indicator ---
        for domain in NEAR_MISS_DOMAINS:
            log_rows.append((_stamp(rng.randint(300, 18000)), ip, domain, "A", "NOERROR"))
            add_truth(ip, domain, "near_miss_benign")

        # --- harmless but looks like a beacon: a program that polls on a timer ---
        cfg = config["benign_poll"]
        if rng.random() < cfg["chance"]:
            for domain in rng.sample(POLL_DOMAINS, rng.randint(1, 2)):
                beats = _timer_beats(rng, rng.randint(*cfg["queries"]), rng.choice(POLL_PERIODS),
                                     rng.uniform(*cfg["jitter"]), cfg["miss_rate"],
                                     rng.randint(0, 1200))
                log_rows += [(_stamp(t), ip, domain, "A", "NOERROR") for t in beats]
                add_truth(ip, domain, "benign_periodic_poll")

        # --- harmless but looks like a tunnel: a CDN that uses many sub-names ---
        cfg = config["benign_cdn"]
        if rng.random() < cfg["chance"]:
            now = rng.randint(1200, 16000)
            for index in range(rng.randint(*cfg["subdomains"])):
                log_rows.append((_stamp(now), ip, f"edge{index}.cdn-assets.example", "A", "NOERROR"))
                now += rng.randint(3, 12)
            add_truth(ip, "cdn-assets.example", "harmless_cdn_subdomains")

        # --- harmless but noisy: a software updater that asks several times in a row ---
        cfg = config["benign_updater"]
        if rng.random() < cfg["chance"]:
            now = rng.randint(1800, 17000)
            for _ in range(rng.randint(*cfg["queries"])):
                log_rows.append((_stamp(now), ip, "updates.vendor.example", "A", "NOERROR"))
                now += int(rng.expovariate(1 / 12)) + 1
            add_truth(ip, "updates.vendor.example", "harmless_updater_burst")

        # --- harmless but looks like a tunnel: mistyped or missing names, mostly NXDOMAIN ---
        cfg = config["benign_typos"]
        if rng.random() < cfg["chance"]:
            now = rng.randint(1500, 16000)
            share = rng.uniform(*cfg["nx_share"])
            for index in range(rng.randint(*cfg["subdomains"])):
                answer = "NXDOMAIN" if rng.random() < share else "NOERROR"
                log_rows.append((_stamp(now), ip, f"host{index}.corp-intranet.example", "A", answer))
                now += rng.randint(2, 10)
            add_truth(ip, "corp-intranet.example", "benign_mistyped_names")

        # --- attack: a beacon with timing jitter that may overlap with harmless polls ---
        cfg = config["beaconing"]
        if rng.random() < cfg["chance"]:
            domain = rng.choice(BEACON_DOMAINS)
            beats = _timer_beats(rng, rng.randint(*cfg["queries"]), rng.choice(BEACON_PERIODS),
                                 rng.uniform(*cfg["jitter"]), cfg["miss_rate"], rng.randint(0, 3600))
            share = rng.uniform(*cfg["nx_share"])
            for t in beats:
                answer = "NXDOMAIN" if rng.random() < share else "NOERROR"
                log_rows.append((_stamp(t), ip, domain, "A", answer))
            add_truth(ip, domain, "slow_robotic_beaconing")

        # --- attack: DNS tunnelling. A slow tunnel spreads out and escapes the 1-minute rule. ---
        cfg = config["tunnelling"]
        if rng.random() < cfg["chance"]:
            parent = rng.choice(TUNNEL_PARENTS)
            now = rng.randint(2400, 15000)
            share = rng.uniform(*cfg["nx_share"])
            for _ in range(rng.randint(*cfg["subdomains"])):
                label = f"{rng.randrange(16 ** 8):08x}"
                answer = "NXDOMAIN" if rng.random() < share else "NOERROR"
                log_rows.append((_stamp(now), ip, f"{label}.{parent}", "TXT", answer))
                now += rng.randint(*cfg["gap_seconds"])
            add_truth(ip, parent, "dns_tunneling")

        # --- attack: a query for a listed indicator ---
        cfg = config["exact_hit"]
        if rng.random() < cfg["chance"]:
            domain = rng.choice(HIT_INDICATORS)
            for _ in range(rng.randint(*cfg["queries"])):
                answer = rng.choice(["NXDOMAIN", "NOERROR"])
                log_rows.append((_stamp(rng.randint(3000, 18000)), ip, domain, "A", answer))
            add_truth(ip, domain, "exact_indicator_hit")

        cfg = config["suffix_hit"]
        if rng.random() < cfg["chance"]:
            domain = f"stage{rng.randint(1, 99)}.{rng.choice(HIT_INDICATORS)}"
            for _ in range(rng.randint(*cfg["queries"])):
                log_rows.append((_stamp(rng.randint(3000, 18000)), ip, domain, "A", "NXDOMAIN"))
            add_truth(ip, domain, "suffix_indicator_hit")

    log_rows.sort(key=lambda row: row[0])
    truth_rows = [(ip, entity, scenario, is_mal, priority)
                  for (ip, entity), (scenario, is_mal, priority) in sorted(truth.items())]
    return log_rows, list(INDICATORS_TI), truth_rows


def write_benchmark(out_dir, seed=SEED, device_count=DEVICE_COUNT, noise=None):
    """Write synthetic_dns.csv, indicators_ti.csv and ground_truth.csv. Return a summary."""
    log_rows, indicator_rows, truth_rows = generate(seed, device_count, noise)
    folder = Path(out_dir)
    folder.mkdir(parents=True, exist_ok=True)

    files = {
        "synthetic_dns.csv": (["timestamp", "client_ip", "queried_domain", "query_type", "response_code"], log_rows),
        "indicators_ti.csv": (["indicator", "description", "source", "confidence", "severity", "date"], indicator_rows),
        "ground_truth.csv": (["client_ip", "entity_domain", "scenario", "is_malicious", "expected_priority"], truth_rows),
    }
    for name, (header, rows) in files.items():
        with (folder / name).open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(header)
            writer.writerows(rows)

    return {"seed": seed, "dns_rows": len(log_rows), "devices": device_count,
            "labelled_entities": len(truth_rows), "folder": str(folder)}
