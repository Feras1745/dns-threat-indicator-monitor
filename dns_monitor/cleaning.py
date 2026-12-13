"""Domain normalization and validation helpers for offline DNS log analysis."""

ALLOWED_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")


def clean_domain(text):
    """Normalize a raw or defanged domain name, or return None if invalid."""
    if not isinstance(text, str):
        return None

    cleaned = text.strip().lower()
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")

    if cleaned.endswith("."):
        cleaned = cleaned[:-1]

    if not cleaned or len(cleaned) > 253:
        return None

    for label in cleaned.split("."):
        if not label or len(label) > 63:
            return None
        if label.startswith("-") or label.endswith("-"):
            return None
        if any(char not in ALLOWED_CHARS for char in label):
            return None

    return cleaned
