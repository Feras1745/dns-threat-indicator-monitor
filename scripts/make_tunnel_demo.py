"""Write a small made-up DNS log that shows the tunnelling detector in the app.

Run:  python scripts/make_tunnel_demo.py

Only .test and .example names and documentation addresses are used. The same run always
writes the same files.
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent / "data" / "tunnel_demo"
START = datetime(2026, 12, 1, 9, 0, 0)


def hex_text(rng, shortest, longest):
    return "".join(rng.choice("0123456789abcdef") for _ in range(rng.randint(shortest, longest)))


def build():
    rng = random.Random(7)
    rows = []

    def add(seconds, client, name):
        stamp = (START + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append((stamp, client, name, "A", "NOERROR"))

    # 1. A slow tunnel: one long name every 15 to 30 minutes. The old counting rule cannot see it.
    now = 0
    for _ in range(16):
        add(now, "192.0.2.21", f"{hex_text(rng, 24, 32)}.slow-drip.test")
        now += rng.randint(900, 1800)
    # 2. A fast tunnel: many long names in about two minutes.
    now = 3600
    for _ in range(24):
        add(now, "192.0.2.22", f"{hex_text(rng, 24, 40)}.exfil-tunnel.test")
        now += rng.randint(2, 7)
    # 3. Ordinary browsing.
    for number, name in enumerate(["www", "mail", "api", "docs", "news", "login", "help"]):
        add(600 + number * 1300, "192.0.2.23", f"{name}.company.example")
    # 4. A harmless content service that uses many short names at once.
    for number in range(12):
        add(5400 + number * 4, "192.0.2.24", f"edge{number}.cdn-assets.example")
    # 5. One query for a domain on the indicator list.
    add(7200, "192.0.2.25", "bad.test")
    rows.sort()
    return rows


def main():
    FOLDER.mkdir(parents=True, exist_ok=True)
    with open(FOLDER / "dns_log.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["timestamp", "client_ip", "queried_domain", "query_type", "response_code"])
        writer.writerows(build())
    source = (FOLDER.parent / "indicators.csv").read_text(encoding="utf-8")
    (FOLDER / "indicators.csv").write_text(source, encoding="utf-8")
    print("Written to", FOLDER)


if __name__ == "__main__":
    main()
