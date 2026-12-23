"""Generate presentation-ready synthetic CSVs under data/final_data/ (100% offline).

Uses ONLY fictional RFC 2606 domains (.test, .example) and RFC 5737 documentation IPs.
Includes realistic normal browsing, exact/suffix Threat Intel hits, an intentional
Allowlist Conflict, robotic C2 beaconing, DNS tunneling, a frequency burst, and 4
malformed rows for live demo validation.
"""
import csv
from datetime import datetime, timedelta
from pathlib import Path
import random

SEED = 2026
BASE_TIME = datetime(2026, 12, 15, 9, 0, 0)
FINAL_DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "final_data"

DEVICES = [
    "192.0.2.10",
    "192.0.2.11",
    "192.0.2.12",
    "192.0.2.14",
    "192.0.2.15",  # Exact TI hit + Allowlist Conflict
    "192.0.2.18",  # Suffix TI hit + Allowlist Conflict
    "192.0.2.20",
    "192.0.2.22",  # Robotic C2 Beaconing
    "198.51.100.11",
    "198.51.100.14",  # Exact + Suffix TI hits (non-conflict)
    "198.51.100.17",
    "198.51.100.25",  # DNS Tunneling (NXDOMAIN burst)
    "203.0.113.10",
    "203.0.113.15",
    "203.0.113.19",  # High-frequency burst flood
    "203.0.113.24",
]

NORMAL_DOMAINS = [
    "portal.corp.example",
    "mail.corp.example",
    "docs.corp.example",
    "calendar.corp.example",
    "hr.corp.example",
    "git.corp.example",
    "wiki.corp.example",
    "sso.corp.example",
    "chat.corp.example",
    "news.example",
    "weather.example",
    "training.example",
]

FINAL_INDICATORS = [
    ("shadow-c2.test", "Known command-and-control relay (intentional allowlist conflict demo)", "Class Lab Feed A (synthetic)", "High", "High", "2026-12-10"),
    ("dropper-hub.test", "Malware payload staging server", "Class Lab Feed B (synthetic)", "High", "High", "2026-12-12"),
    ("phish-kit.test", "Credential harvesting phishing infrastructure", "Class Lab Feed C (synthetic)", "High", "High", "2026-12-11"),
    ("botnet-panel.test", "Botnet controller check-in domain", "Class Honeypot (synthetic)", "High", "High", "2026-12-09"),
    ("ransom-gate.test", "Ransomware key-exchange endpoint", "Class Lab Advisory (synthetic)", "High", "High", "2026-12-14"),
    ("stealer-drop.test", "Info-stealer exfiltration collector", "Class Lab Feed A (synthetic)", "High", "High", "2026-12-13"),
    ("loader-cdn.test", "Suspicious second-stage loader host", "Class Lab Feed D (synthetic)", "Medium", "High", "2026-12-08"),
    ("proxy-mesh.test", "Residential proxy C2 tunnel node", "Class SOC Watchlist (synthetic)", "Medium", "Medium", "2026-12-07"),
    ("cryptominer-pool.test", "Unauthorized browser miner stratum pool", "Class Community Feed (synthetic)", "Medium", "Medium", "2026-12-06"),
    ("fake-update.test", "Trojanized software updater domain", "Class Lab Feed B (synthetic)", "High", "High", "2026-12-12"),
    ("dga-seed-01.test", "Algorithmically generated C2 seed domain", "Class Lab Feed E (synthetic)", "Medium", "High", "2026-12-05"),
    ("malvertising-net.test", "Malicious redirector network", "Class Community Feed (synthetic)", "Low", "Medium", "2026-12-04"),
    ("exfil-relay.test", "Suspicious DNS data relay", "Class Honeypot (synthetic)", "High", "High", "2026-12-14"),
    ("cobalt-sim.test", "Simulated beacon C2 profile domain", "Class Exercise Feed (synthetic)", "High", "High", "2026-12-15"),
    ("rogue-vpn.test", "Unapproved external tunnel endpoint", "Class SOC Watchlist (synthetic)", "Low", "Low", "2026-12-03"),
    ("credential-portal.test", "Look-alike corporate SSO phishing host", "Class Lab Feed C (synthetic)", "High", "High", "2026-12-13"),
]

FINAL_ALLOWLIST = [
    "cdn-static.example",
    "updates.corp-os.example",
    "sso.corp.example",
    "mail.corp.example",
    "docs.corp.example",
    "calendar.corp.example",
    "portal.corp.example",
    "telemetry.corp-os.example",
    "assets.corp.example",
    # Intentionally misconfigured/poisoned domain that ALSO exists in final_indicators.csv:
    "shadow-c2.test",
]


def generate_final_data(seed=SEED, out_dir=FINAL_DATA_DIR):
    """Create final_dns_log.csv, final_indicators.csv, and final_allowlist.csv."""
    rng = random.Random(seed)
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    rows = []

    # 1. Normal human background browsing (~1,200 rows across 16 devices over 4 hours)
    for ip in DEVICES:
        t_sec = rng.randint(0, 300)
        for _ in range(74):
            t_sec += int(rng.expovariate(1 / 170.0)) + 2
            if t_sec > 14400:
                break
            domain = rng.choice(NORMAL_DOMAINS)
            qtype = rng.choices(["A", "AAAA", "HTTPS"], weights=[75, 20, 5])[0]
            rcode = rng.choices(["NOERROR", "NXDOMAIN"], weights=[97, 3])[0]
            ts = (BASE_TIME + timedelta(seconds=t_sec)).strftime("%Y-%m-%d %H:%M:%S")
            rows.append((ts, ip, domain, qtype, rcode))

    # 2. Harmless allowlisted CDN multi-subdomain burst & OS updater burst (suppressed by allowlist)
    for sub_i in range(7):
        ts = (BASE_TIME + timedelta(seconds=1800 + sub_i * 5)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append((ts, "192.0.2.10", f"edge{sub_i}.cdn-static.example", "A", "NOERROR"))

    for off in [0, 3, 14, 19, 38, 44]:
        ts = (BASE_TIME + timedelta(seconds=2400 + off)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append((ts, "192.0.2.11", "updates.corp-os.example", "A", "NOERROR"))

    # 3. Exact & Suffix Threat Intel hits WITH Allowlist Conflict (shadow-c2.test)
    rows.append(
        (
            (BASE_TIME + timedelta(seconds=3120)).strftime("%Y-%m-%d %H:%M:%S"),
            "192.0.2.15",
            "shadow-c2.test",
            "A",
            "NXDOMAIN",
        )
    )
    rows.append(
        (
            (BASE_TIME + timedelta(seconds=3250)).strftime("%Y-%m-%d %H:%M:%S"),
            "192.0.2.18",
            "stage1.shadow-c2.test",
            "A",
            "NXDOMAIN",
        )
    )

    # 4. Exact & Suffix Threat Intel hits (NOT in allowlist)
    rows.append(
        (
            (BASE_TIME + timedelta(seconds=4200)).strftime("%Y-%m-%d %H:%M:%S"),
            "198.51.100.14",
            "dropper-hub.test",
            "A",
            "NOERROR",
        )
    )
    rows.append(
        (
            (BASE_TIME + timedelta(seconds=4380)).strftime("%Y-%m-%d %H:%M:%S"),
            "198.51.100.14",
            "login-verify.phish-kit.test",
            "A",
            "NXDOMAIN",
        )
    )

    # 5. Robotic C2 Beaconing (~60s +/- 1s jitter -> CV ~ 0.015, 14 queries)
    beacon_t = 5400
    for _ in range(14):
        ts = (BASE_TIME + timedelta(seconds=beacon_t)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append((ts, "192.0.2.22", "heartbeat-sync.test", "A", "NOERROR"))
        beacon_t += 60 + rng.randint(-1, 1)

    # 6. DNS Tunneling (10 random hex subdomains within 45s, 90% NXDOMAIN)
    tunnel_start = 7200
    for i in range(10):
        lbl = f"{rng.randrange(16**10):010x}"
        ts = (BASE_TIME + timedelta(seconds=tunnel_start + i * 5)).strftime("%Y-%m-%d %H:%M:%S")
        rcode = "NXDOMAIN" if i < 9 else "NOERROR"
        rows.append((ts, "198.51.100.25", f"{lbl}.exfil-pipe.test", "TXT", rcode))

    # 7. High-frequency burst flood (9 queries within 30s, irregular timing -> frequency alert)
    flood_start = 9000
    for off in [0, 1, 2, 7, 15, 16, 23, 28, 30]:
        ts = (BASE_TIME + timedelta(seconds=flood_start + off)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append((ts, "203.0.113.19", "poller-flood.example", "A", "SERVFAIL"))

    # Sort all valid rows chronologically
    rows.sort(key=lambda item: item[0])

    # 8. Append 4 intentionally malformed rows at the end for Rejected Rows demo
    rows.extend(
        [
            ("not-a-timestamp", "192.0.2.10", "portal.corp.example", "A", "NOERROR"),
            ("2026-12-15 13:05:00", "999.88.77.66", "portal.corp.example", "A", "NOERROR"),
            ("2026-12-15 13:05:10", "192.0.2.12", "", "A", "NOERROR"),
            ("2026-12-15 13:05:20", "192.0.2.14", "-invalid-.example", "A", "NOERROR"),
        ]
    )

    dns_csv = out_path / "final_dns_log.csv"
    with dns_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["timestamp", "client_ip", "queried_domain", "query_type", "response_code"])
        writer.writerows(rows)

    ind_csv = out_path / "final_indicators.csv"
    with ind_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["indicator", "description", "source", "confidence", "severity", "date"])
        writer.writerows(FINAL_INDICATORS)

    allow_csv = out_path / "final_allowlist.csv"
    with allow_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["domain"])
        for dom in FINAL_ALLOWLIST:
            writer.writerow([dom])

    return {
        "dns_rows": len(rows),
        "valid_expected": len(rows) - 4,
        "rejected_expected": 4,
        "indicators": len(FINAL_INDICATORS),
        "allowlist": len(FINAL_ALLOWLIST),
    }


if __name__ == "__main__":
    info = generate_final_data()
    print(
        f"Created data/final_data/: {info['dns_rows']} DNS rows "
        f"({info['valid_expected']} valid, {info['rejected_expected']} malformed), "
        f"{info['indicators']} Threat Intel indicators, {info['allowlist']} allowlist entries."
    )
