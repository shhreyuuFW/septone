"""Transport-level safety profile guardrails for Septone."""

from __future__ import annotations

from urllib.parse import unquote_plus

import httpx
import regex

from septone.core.config import SafetyProfile

_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DESTRUCTIVE_SQL_PATTERNS: tuple[regex.Pattern[str], ...] = (
    regex.compile(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b", regex.IGNORECASE),
    regex.compile(r"\bTRUNCATE\s+TABLE\b", regex.IGNORECASE),
    regex.compile(r";\s*DROP\b", regex.IGNORECASE),
)
_INSPECTION_TIMEOUT_SECONDS = 0.2


class SafetyProfileViolation(PermissionError):
    """Raised when an outgoing request violates the active SafetyProfile."""


def _contains_destructive_sql(text: str) -> str | None:
    if not text:
        return None
    for pattern in _DESTRUCTIVE_SQL_PATTERNS:
        match = pattern.search(text, timeout=_INSPECTION_TIMEOUT_SECONDS)
        if match is not None:
            return match.group(0)
    return None


class SafetyProfileGuard:
    """Enforces passive, safe-active, and aggressive invariants on HTTP requests."""

    @classmethod
    def validate_request(cls, request: httpx.Request, profile: SafetyProfile) -> None:
        """Raise SafetyProfileViolation if `request` is disallowed under `profile`."""
        method = request.method.upper()

        if profile is SafetyProfile.PASSIVE:
            if method in _MUTATING_METHODS:
                raise SafetyProfileViolation(
                    f"Method '{method}' is blocked under safety profile 'passive'."
                )
            return

        if profile is SafetyProfile.SAFE_ACTIVE:
            allow_owned_delete = (
                request.extensions.get("septone_allow_owned_delete") is True
            )
            if method == "DELETE" and not allow_owned_delete:
                raise SafetyProfileViolation(
                    "Unowned DELETE requests are blocked under safety profile 'safe-active'."
                )

            decoded_query = unquote_plus(request.url.query.decode("utf-8", errors="ignore"))
            matched_query = _contains_destructive_sql(decoded_query)
            if matched_query is not None:
                raise SafetyProfileViolation(
                    f"Destructive SQL payload '{matched_query}' in query is blocked under "
                    f"'safe-active'."
                )

            try:
                raw_body = request.content
            except httpx.RequestNotRead:
                raw_body = b""

            if raw_body:
                body_text = unquote_plus(raw_body.decode("utf-8", errors="ignore"))
                matched_body = _contains_destructive_sql(body_text)
                if matched_body is not None:
                    raise SafetyProfileViolation(
                        f"Destructive SQL payload '{matched_body}' in body is blocked under "
                        f"'safe-active'."
                    )
