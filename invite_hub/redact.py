"""Bug 14: secrets never reach logs, audit entries or diagnostics."""

from __future__ import annotations

import logging
import re

SECRET_PARAMS = ("p", "t", "s", "apikey", "api_key", "token", "jwt", "password", "pw", "secret", "key")

_QUERY = re.compile(r"(?i)([?&](?:" + "|".join(SECRET_PARAMS) + r")=)[^&#\s\"']*")
_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_HEADER = re.compile(
    r"(?i)\b(authorization|x-nd-authorization|x-api-key|x-emby-token|cookie|set-cookie)"
    r"(\s*[:=]\s*)[^\n,;]+"
)
_JSON = re.compile(
    r"(?i)([\"'](?:password|pw|token|accesstoken|apikey|api_key|secret|subsonictoken|subsonicsalt)"
    r"[\"']\s*:\s*[\"'])[^\"']*"
)
_BEARER = re.compile(r"(?i)\b(bearer|token=)\s*[A-Za-z0-9._~+/=-]{8,}")


def redact(text: str) -> str:
    text = _USERINFO.sub(r"\1***:***@", text)
    text = _QUERY.sub(r"\1***", text)
    text = _HEADER.sub(r"\1\2***", text)
    text = _JSON.sub(r"\1***", text)
    return _BEARER.sub(r"\1 ***", text)


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        return True


def install_log_redaction() -> None:
    f = RedactingFilter()
    for h in logging.getLogger().handlers:
        h.addFilter(f)
    for name in ("uvicorn", "uvicorn.access", "uvicorn.error", "httpx"):
        for h in logging.getLogger(name).handlers:
            h.addFilter(f)
    # httpx logs full request URLs at INFO; keep it quiet unless debugging.
    logging.getLogger("httpx").setLevel(logging.WARNING)
