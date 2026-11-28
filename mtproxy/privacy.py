"""What we show about a request in the logs and on the dashboard."""
import re

CREDENTIALS = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)[^/]*@")


def safe_target(text, keep_query=False):
    """Hide a password in the address and (unless asked) the ?query part.

    The query often holds tokens or passwords, so we only show that one exists.
    """
    text = CREDENTIALS.sub(r"\1", text)
    if not keep_query and "?" in text:
        text = text.split("?", 1)[0] + "?..."
    return text