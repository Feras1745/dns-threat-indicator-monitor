"""Domain cleaning for the DNS Threat Indicator Monitoring Tool.

clean_domain() turns a raw domain string (from a DNS log, an indicator list
or an allowlist) into one normal form so that the same domain written in
different ways is still matched. It never contacts or resolves any domain.
"""

import re

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63
# Short second-level labels used in names such as example.co.uk or example.edu.eg.
SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "net", "org"}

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
    if not isinstance(text, str):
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
        if not _LABEL_PATTERN.fullmatch(label):
            return None

    # 6. Valid
    return domain


def _is_hidden_label(label):
    """A label in front of the main domain. It may also hold symbols such as "ö" or "¾".

    Tunnelling tools put raw data there, so these rows must be checked, not skipped.
    Spaces, control characters and odd ASCII signs are still refused.
    """
    return (0 < len(label) <= MAX_LABEL_LENGTH
            and all(_LABEL_PATTERN.fullmatch(c) if c.isascii() else c.isprintable() and not c.isspace()
                    for c in label))


def clean_log_domain(text):
    """Like clean_domain(), for names found in a DNS log.

    The main domain (the end of the name) follows the same strict rules. Only the parts in front
    of it may hold other symbols. The bad-domain list and the safe list stay strict.
    """
    domain = clean_domain(text)
    if domain is not None or not isinstance(text, str):
        return domain

    domain = text.strip().lower().replace("[.]", ".").replace("(.)", ".")
    if domain.endswith("."):
        domain = domain[:-1]
    labels = domain.split(".")
    if not domain or len(domain) > MAX_DOMAIN_LENGTH:
        return None

    # The main domain is the last 2 labels, or 3 for names such as example.co.uk.
    size = 3 if len(labels) >= 4 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    front, main = labels[:-size], labels[-size:]
    if not front or clean_domain(".".join(main)) is None or not all(map(_is_hidden_label, front)):
        return None
    return domain

