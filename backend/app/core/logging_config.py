"""Structured application logging with automatic secret/PII redaction."""

from __future__ import annotations

import logging
import re

SENSITIVE_PATTERNS = [
    (re.compile(r"(?i)(authorization|bearer|token|api[_-]?key|password|secret)\s*[:=]\s*[^\s,;]+"), r"\1=[REDACTED]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
]


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, tokens, API keys, and sensitive PII from logs and events."""
    if not text:
        return text
    cleaned = text
    for pattern, repl in SENSITIVE_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        return True


def configure_logging() -> logging.Logger:
    logger = logging.getLogger("cybershield")
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            '{"timestamp":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","message":"%(message)s"}'
        )
        handler.setFormatter(formatter)
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger
