# 02 — Domain Cleaning & Indicator Matching

## 1. Plain-English Overview

Before comparing DNS logs against threat indicators, every domain is normalized into a strict canonical form—lowercased, defanged markers (`[.]`, `(.)`) restored for matching, trailing DNS root dot removed, and RFC label limits verified. Indicator matching then checks for exact matches first and optional dot-boundary subdomain matches second, ensuring false-positive substring collisions never occur.

## 2. Exact Technical Architecture

- **`dns_monitor/cleaning.py` (`clean_domain(text)`)**:
  - Rejects non-strings (`None` returned).
  - Strips whitespace, lowercases, replaces `[.]` and `(.)` with `.`, removes at most one trailing `.`.
  - Rejects empty strings, total length > 253, empty labels (e.g., `bad..test` or `bad.test..`), labels > 63 chars, labels starting or ending with `-`, or characters outside ASCII `a-z`, `0-9`, `-`, `_` (underscores allowed for service records such as `_sip[.]example`).
- **`dns_monitor/matching.py`**:
  - `find_domain_match(domain, indicator_map, use_suffix=True)`: checks exact dictionary membership first; if `use_suffix=True`, iterates `labels[1:]`, `labels[2:]`, ... from longest parent suffix to shortest so the most specific indicator wins without ever using plain substring `in`.
  - `match_indicators(logs, indicators, use_suffix=True)`: outputs a DataFrame with `FINDING_COLUMNS` and deterministic `finding_id = f"{method}|{client_ip}|{domain}|{timestamp:%Y-%m-%d %H:%M:%S}|{row_no}"`. Every explanation ends with `"Review needed; this is not proof of compromise."`.
  - `apply_allowlist(findings, allowlist) -> (kept, removed)`: suppresses ONLY `frequency` and `many_subdomains` rows whose `domain` is allowlisted; **never** suppresses `exact` or `suffix` indicator matches.
  - `add_priority(findings)`: maps `exact` -> `High`, `suffix`/`many_subdomains` -> `Medium`, `frequency` -> `Low`, sorted `High -> Medium -> Low` then `timestamp`.

## 3. Edge Cases & Tests

Verified in `tests/test_cleaning.py` and `tests/test_matching.py`:
- Valid normalization: `A.Bad.Test.` -> `a.bad.test`, `_sip.example`, `Bad[.]Test`, `bad(.)test`, 63-char label.
- Invalid rejections: `None`, `123`, empty/spaces, `bad.test..`, `-bad.test`, `bad-.test`, `bad test`, 64-char label, >253-char domain.
- Suffix toggle off matches only row 3 (`bad[.]test`); toggle on matches row 3 (`exact`) and row 4 (`a[.]bad[.]test`, `suffix`) while ignoring row 5 (`notbad[.]test`) and row 6 (`bad[.]test[.]example`).
- Longest indicator wins: `host[.]a[.]bad[.]test` matches `a[.]bad[.]test` over `bad[.]test`.
- Allowlist containing `bad[.]test` and `repeat[.]example` removes behavioral bursts (`frequency`/`many_subdomains`) while keeping `exact`/`suffix` hits intact.

## 4. 30-Second Viva Q&A

- **Q: Why not use Python's `indicator in domain` for subdomain matching?**
  **A:** Plain substring checks cause false positives: `bad[.]test` would wrongly match `notbad[.]test` and `bad[.]test[.]example`. Splitting on dots and testing parent suffixes enforces strict DNS label boundaries and guarantees longest-match precedence.
- **Q: Why doesn't the allowlist hide `exact` or `suffix` alerts?**
  **A:** Allowlists are meant to silence noisy legitimate services on behavioral burst rules (`frequency`, `many_subdomains`). Allowing an allowlist entry to override a threat-intelligence indicator would risk hiding genuine compromise.
