"""Domain cleaning for the DNS Threat Indicator Monitoring Tool.

clean_domain() turns a raw domain string (from a DNS log, an indicator list
or an allowlist) into one normal form so that the same domain written in
different ways is still matched. It never contacts or resolves any domain.
"""

import re

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63

# Allowed characters in one label: a-z, 0-9, hyphen and underscore
# (underscore is kept for service records such as _sip.example).
_LABEL_PATTERN = re.compile(r"^[a-z0-9_-]+$")


def clean_domain(text):
    """Return the cleaned domain, or None if it is not a valid domain.

    Steps, in this order:
    1. Strip spaces at both ends and lowercase.
    2. Replace defanged dots "[.]" and "(.)" with ".".
    3. Remove one trailing dot, if there is one.
    4. Return None if empty or longer than 253 characters.
    5. Split at dots; return None if any label is empty, longer than 63,
       starts or ends with "-", or has characters other than a-z, 0-9, -, _.
    6. Otherwise return the cleaned text.
    """
    if text is None or not isinstance(text, str):
        return None

    # 1. Trim and lowercase
    domain = text.strip().lower()

    # 2. Undo defanging (our own addition)
    domain = domain.replace("[.]", ".").replace("(.)", ".")

    # 3. Remove at most one trailing dot
    if domain.endswith("."):
        domain = domain[:-1]

    # 4. Overall length check
    if not domain or len(domain) > MAX_DOMAIN_LENGTH:
        return None

    # 5. Check every label
    for label in domain.split("."):
        if not label or len(label) > MAX_LABEL_LENGTH:
            return None
        if label.startswith("-") or label.endswith("-"):
            return None
        if not _LABEL_PATTERN.match(label):
            return None

    # 6. Valid
    return domain
