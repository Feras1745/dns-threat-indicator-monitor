# 03 — Behavioral Sliding Windows

## 1. Plain-English Overview

Not every malicious domain appears on an indicator list. Two sliding-window behavioral detectors flag suspicious query patterns directly from log timing: repeated queries to the same domain (potential beaconing or polling loops) and bursts of many distinct subdomains under a single parent domain (potential DNS tunneling or DGA activity).

## 2. Exact Technical Architecture

- **`dns_monitor/frequency.py` (`detect_frequency(logs, threshold=5, window_minutes=1)`)**:
  - Validates `threshold >= 2` and `window_minutes >= 1`.
  - Groups logs by `(client_ip, clean_domain)`, sorts by `(timestamp, row_no)`, and runs a two-pointer sliding window (`find_bursts`) where `times[end + 1] - times[start] <= window`.
  - Overlapping windows that share a query are merged into a single burst finding so one sustained spike does not flood analysts with duplicate alerts.
  - Generates `finding_id = f"frequency|{client_ip}|{domain}|{first_time:%Y-%m-%d %H:%M:%S}|{rows}"` with `;`-joined `row_numbers` and unique sorted `response_code` values.
- **`dns_monitor/subdomains.py` (`detect_many_subdomains(logs, threshold=5, window_minutes=1)`)**:
  - Extracts `parent_domain(domain)` using a static offline `SECOND_LEVEL` set (`ac`, `co`, `com`, `edu`, `gov`, `net`, `org`) so 2-letter ccTLDs like `www[.]uni[.]edu[.]eg` resolve to `uni[.]edu[.]eg` without any network Public Suffix List download.
  - Groups by `(client_ip, parent)` and triggers when `len(set(names[start:end + 1])) >= threshold` within `window_minutes`.
  - Generates `finding_id = f"many_subdomains|{client_ip}|{parent}|{first_time:%Y-%m-%d %H:%M:%S}|{rows}"` with `count = unique_subdomain_count`.

## 3. Edge Cases & Tests

Verified in `tests/test_frequency.py` and `tests/test_subdomains.py`:
- Exact threshold reached vs. one below threshold (4 queries do not alert at default 5).
- Exact window edge (60 seconds alerts) vs. just outside window (61 seconds does not alert).
- Slow queries spaced 20s apart do not alert at 1-minute window, but alert when `window_minutes=2`.
- Overlapping 9-query burst merges into 1 finding; two bursts 10 minutes apart produce 2 separate findings.
- Different clients are counted independently; unsorted input rows are sorted before windowing.
- Repeating the exact same subdomain 8 times does NOT trigger `many_subdomains` (requires distinct names).
- Bad settings (`threshold < 2`, `window_minutes < 1`) raise `ValueError`.

## 4. 30-Second Viva Q&A

- **Q: Why merge overlapping bursts instead of alerting on every sliding window?**
  **A:** Without merging, a 9-query burst at threshold 5 would generate 5 overlapping alerts for the same incident, causing alert fatigue. Merging overlapping windows produces one clean finding containing all 9 supporting row numbers.
- **Q: How does `parent_domain` handle `.edu.eg` or `.co.uk` offline?**
  **A:** It checks whether the final label has length 2 and the second-to-last label is in a compact static `SECOND_LEVEL` set; if so, the parent uses 3 labels instead of 2—100% offline.
