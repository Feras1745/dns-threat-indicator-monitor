"""Generate a reproducible 50,000+ row synthetic DNS benchmark dataset (100% offline).

Uses ONLY RFC 2606 fictional domains (.test, .example) and RFC 5737 documentation IPs
(192.0.2.x, 198.51.100.x, 203.0.113.x). Outputs gitignored CSVs under data/benchmark/.
"""
import csv
from datetime import datetime, timedelta
from pathlib import Path
import random

SEED = 42
BASE_TIME = datetime(2026, 12, 1, 8, 0, 0)
BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "data" / "benchmark"

NORMAL_DOMAINS = [
    "portal.example",
    "mail.example",
    "docs.example",
    "intranet.example",
    "calendar.example",
    "hr.example",
    "library.example",
    "repo.example",
    "wiki.example",
    "status.example",
    "helpdesk.example",
    "learning.example",
]

NEAR_MISS_DOMAINS = [
    "notbad.test",
    "bad.test.example",
    "my-malware-c2.example",
]

INDICATORS_TI = [
    ("bad.test", "Fictional C2 indicator", "Offline ThreatFox Sim", "High", "High", "2026-11-28"),
    ("malware-c2.example", "Fictional C2 beacon domain", "Offline URLhaus Sim", "High", "High", "2026-11-29"),
    ("dropper.test", "Fictional payload host", "Internal Honeypot", "Medium", "High", "2026-11-30"),
    ("botnet-ctrl.test", "Fictional controller domain", "Offline SOC Feed", "High", "High", "2026-12-01"),
    ("suspect-cdn.test", "Low-confidence watchlist entry", "Community Feed Sim", "Low", "Medium", "2026-11-25"),
]


def _build_device_pool():
    """Return 40 RFC 5737 documentation IP addresses."""
    devices = [f"192.0.2.{i}" for i in range(10, 30)]
    devices += [f"198.51.100.{i}" for i in range(10, 20)]
    devices += [f"203.0.113.{i}" for i in range(10, 20)]
    return devices


def generate_benchmark(seed=SEED, out_dir=BENCHMARK_DIR):
    """Generate synthetic_dns_50k.csv, indicators_ti.csv, and ground_truth.csv."""
    rng = random.Random(seed)
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    devices = _build_device_pool()
    log_rows = []
    truth_map = {}

    def add_truth(ip, entity, scenario, is_malicious, expected_priority):
        # Preserve malicious label if an entity appears in multiple events
        key = (ip, entity)
        if key not in truth_map or is_malicious > truth_map[key][1]:
            truth_map[key] = (scenario, is_malicious, expected_priority)

    for dev_idx, ip in enumerate(devices):
        # 1. Normal human browsing (~1,350 rows per device -> 50,000+ rows total)
        for domain in NORMAL_DOMAINS:
            t_sec = rng.randint(0, 600)
            n_queries = rng.randint(105, 128)
            for _ in range(n_queries):
                # Bursty/irregular human gaps (exponential-like high CV)
                t_sec += int(rng.expovariate(1 / 190.0)) + 1
                if t_sec > 28800:
                    break
                ts = (BASE_TIME + timedelta(seconds=t_sec)).strftime("%Y-%m-%d %H:%M:%S")
                log_rows.append((ts, ip, domain, "A", "NOERROR"))
            add_truth(ip, domain, "normal_browsing", 0, "Low")

        # 2. Near-miss domains (dot-boundary safety check, benign)
        for nm_domain in NEAR_MISS_DOMAINS:
            t_sec = rng.randint(300, 18000)
            ts = (BASE_TIME + timedelta(seconds=t_sec)).strftime("%Y-%m-%d %H:%M:%S")
            log_rows.append((ts, ip, nm_domain, "A", "NOERROR"))
            add_truth(ip, nm_domain, "near_miss_benign", 0, "Low")

        # 3. Harmless look-alike: CDN many-subdomains (NOERROR, bursts of 7 distinct subdomains)
        if dev_idx % 2 == 0:
            cdn_parent = "cdn-assets.example"
            burst_start = rng.randint(1200, 16000)
            for sub_i in range(7):
                ts = (BASE_TIME + timedelta(seconds=burst_start + sub_i * 6)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                log_rows.append((ts, ip, f"edge{sub_i}.{cdn_parent}", "A", "NOERROR"))
            add_truth(ip, cdn_parent, "harmless_cdn_subdomains", 0, "Low")

        # 4. Harmless look-alike: Noisy software updater burst (repeated NOERROR, irregular gaps)
        if dev_idx % 2 == 1:
            upd_domain = "updates.vendor.example"
            burst_start = rng.randint(1800, 17000)
            offsets = [0, 2, 18, 21, 52, 55]  # irregular gaps -> high CV, triggers 1-min frequency
            for off in offsets:
                ts = (BASE_TIME + timedelta(seconds=burst_start + off)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                log_rows.append((ts, ip, upd_domain, "A", "NOERROR"))
            add_truth(ip, upd_domain, "harmless_updater_burst", 0, "Low")

        # 5. Malicious: Slow robotic C2 beaconing (every 180s +/- 3s -> very low CV, misses 1-min freq!)
        if dev_idx % 3 == 0:
            beacon_domain = "sync-node.test" if dev_idx % 2 == 0 else "telemetry-c2.test"
            t_sec = rng.randint(600, 3600)
            for _ in range(12):
                ts = (BASE_TIME + timedelta(seconds=t_sec)).strftime("%Y-%m-%d %H:%M:%S")
                log_rows.append((ts, ip, beacon_domain, "A", "NOERROR"))
                t_sec += 180 + rng.randint(-3, 3)
            add_truth(ip, beacon_domain, "slow_robotic_beaconing", 1, "Medium")

        # 6. Malicious: DNS tunneling (many unique subdomains + high NXDOMAIN ratio)
        if dev_idx % 3 == 1:
            tunnel_parent = "exfil-tunnel.test" if dev_idx % 2 == 0 else "dga-drop.test"
            burst_start = rng.randint(2400, 15000)
            for sub_i in range(9):
                hex_lbl = f"{rng.randrange(16**8):08x}"
                ts = (BASE_TIME + timedelta(seconds=burst_start + sub_i * 5)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                rcode = "NXDOMAIN" if sub_i < 8 else "NOERROR"
                log_rows.append((ts, ip, f"{hex_lbl}.{tunnel_parent}", "TXT", rcode))
            add_truth(ip, tunnel_parent, "dns_tunneling", 1, "High")

        # 7. Malicious: Exact & suffix indicator hits
        if dev_idx % 4 == 0:
            ts = (BASE_TIME + timedelta(seconds=rng.randint(3000, 18000))).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            log_rows.append((ts, ip, "bad.test", "A", "NXDOMAIN"))
            add_truth(ip, "bad.test", "exact_indicator_hit", 1, "High")

        if dev_idx % 4 == 1:
            ts = (BASE_TIME + timedelta(seconds=rng.randint(3000, 18000))).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            sub_hit = f"stage{dev_idx}.malware-c2.example"
            log_rows.append((ts, ip, sub_hit, "A", "NXDOMAIN"))
            add_truth(ip, sub_hit, "suffix_indicator_hit", 1, "High")

    # Sort chronologically for realistic log ordering
    log_rows.sort(key=lambda r: r[0])

    dns_csv = out_path / "synthetic_dns_50k.csv"
    with dns_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["timestamp", "client_ip", "queried_domain", "query_type", "response_code"])
        writer.writerows(log_rows)

    ti_csv = out_path / "indicators_ti.csv"
    with ti_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["indicator", "description", "source", "confidence", "severity", "date"])
        writer.writerows(INDICATORS_TI)

    gt_csv = out_path / "ground_truth.csv"
    with gt_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["client_ip", "entity_domain", "scenario", "is_malicious", "expected_priority"])
        for (ip, entity), (scenario, is_mal, exp_prio) in sorted(truth_map.items()):
            writer.writerow([ip, entity, scenario, is_mal, exp_prio])

    return {
        "dns_rows": len(log_rows),
        "devices": len(devices),
        "ground_truth_entities": len(truth_map),
        "dns_csv": str(dns_csv),
        "indicators_csv": str(ti_csv),
        "ground_truth_csv": str(gt_csv),
    }


if __name__ == "__main__":
    summary = generate_benchmark()
    print(
        f"Generated {summary['dns_rows']:,} DNS rows across {summary['devices']} devices "
        f"({summary['ground_truth_entities']} labelled entities) in {BENCHMARK_DIR}"
    )
