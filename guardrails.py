"""Input-validation guardrails module."""


def sanitize_input(text: str) -> str:
    """Strip dangerous characters from user input."""
    dangerous = "<>&'\"`;\\$"
    return "".join(ch for ch in text if ch not in dangerous)


def reject_sql_injection(text: str) -> None:
    """Raise ValueError if the input contains SQL keywords."""
    keywords = {
        "select", "insert", "update", "delete", "drop",
        "alter", "create", "truncate", "exec", "execute",
        "union", "grant", "revoke",
    }
    lowered = text.lower()
    if any(kw in lowered for kw in keywords):
        raise ValueError("Potential SQL injection detected in input")
