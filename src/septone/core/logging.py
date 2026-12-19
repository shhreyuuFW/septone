"""Structured logging configuration and PII scrubbing filter for Septone."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from septone.security.redactor import PIIRedactor


class PIIRedactingLogFilter(logging.Filter):
    """Scrub PII and credentials from log messages before emission."""

    def __init__(self, redactor: PIIRedactor | None = None) -> None:
        super().__init__()
        if redactor is None:
            from septone.security.redactor import PIIRedactor as _PIIRedactor

            redactor = _PIIRedactor()
        self._redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        redacted = self._redactor.redact_text(msg).redacted_text
        record.msg = redacted
        record.args = ()
        return True


def configure_logging(
    level: str = "INFO",
    *,
    redactor: PIIRedactor | None = None,
) -> logging.Logger:
    """Configure and return the root `septone` logger with PII redaction enabled."""
    logger = logging.getLogger("septone")
    resolved_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(resolved_level)

    if not logger.handlers:
        stream_handler = logging.StreamHandler()
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

    for active_handler in logger.handlers:
        if not any(
            isinstance(existing, PIIRedactingLogFilter) for existing in active_handler.filters
        ):
            active_handler.addFilter(PIIRedactingLogFilter(redactor=redactor))

    return logger
