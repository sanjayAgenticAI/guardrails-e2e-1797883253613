"""Input-validation guardrails module.

SQL injection must be prevented with parameterized queries / prepared
statements at the data-access layer, not by filtering input keywords.
Keyword blacklists are not a reliable injection defense and reject
legitimate input. This module does not attempt to detect SQL injection.
"""

import html
import logging

logger = logging.getLogger(__name__)

MAX_INPUT_LENGTH = 10_000


def _validate(text: str) -> None:
    """Validate that text is a str within the maximum allowed length."""
    if text is None:
        reason = "input is None"
        logger.warning("input rejected: %s", reason)
        raise ValueError(reason)
    if not isinstance(text, str):
        reason = f"expected str, got {type(text).__name__}"
        logger.warning("input rejected: %s", reason)
        raise TypeError(reason)
    if len(text) > MAX_INPUT_LENGTH:
        reason = f"input exceeds maximum length of {MAX_INPUT_LENGTH}"
        logger.warning("input rejected: %s", reason)
        raise ValueError(reason)


def sanitize_input(text: str) -> str:
    """Return the input unchanged; escaping must be applied at the output context.

    Character stripping is not a valid sanitization strategy. For HTML
    output use escape_html; for SQL contexts use parameter binding.
    """
    _validate(text)
    return text


def escape_html(text: str) -> str:
    """Escape text for HTML output contexts using html.escape(text, quote=True).

    SQL contexts must use parameter binding, not this function.
    """
    _validate(text)
    return html.escape(text, quote=True)


def reject_sql_injection(text: str) -> None:
    """No-op retained for API compatibility.

    Keyword matching is not a reliable injection defense; parameterized
    queries are required at the data-access layer.
    """
    _validate(text)
    return None


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print(sanitize_input("hello"))
    print(escape_html("<b>hi</b>"))
    reject_sql_injection("SELECT * FROM users")
