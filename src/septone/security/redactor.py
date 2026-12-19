"""Zero-raw-PII redaction pipeline with checksum and entropy validation."""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
from collections import Counter
from enum import StrEnum
from typing import Any

import regex
from pydantic import BaseModel, ConfigDict

from septone.models.finding import Evidence, Finding, HttpTransaction


class PIIType(StrEnum):
    """Classified PII or credential types handled by `PIIRedactor`."""

    CREDIT_CARD = "CREDIT_CARD"
    AADHAAR = "AADHAAR"
    SSN = "SSN"
    EMAIL = "EMAIL"
    AWS_ACCESS_KEY = "AWS_ACCESS_KEY"
    GITHUB_TOKEN = "GITHUB_TOKEN"  # noqa: S105
    STRIPE_KEY = "STRIPE_KEY"
    JWT = "JWT"
    PRIVATE_KEY = "PRIVATE_KEY"
    DATABASE_URL = "DATABASE_URL"
    PASSWORD = "PASSWORD"  # noqa: S105
    GENERIC_SECRET = "GENERIC_SECRET"  # noqa: S105
    SENSITIVE_HEADER = "SENSITIVE_HEADER"


_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV: tuple[int, ...] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def is_valid_luhn(raw: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum."""
    digits = raw.replace(" ", "").replace("-", "")
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def verhoeff_check_digit(base_digits: str) -> int:
    """Compute the Verhoeff check digit for a non-empty string of decimal digits."""
    if not base_digits or not base_digits.isdigit():
        raise ValueError("base_digits must be a non-empty string of digits.")
    c = 0
    for idx, ch in enumerate(reversed(base_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return _VERHOEFF_INV[c]


def is_valid_verhoeff(digits: str) -> bool:
    """Verify that `digits` has a valid Verhoeff checksum."""
    if not digits or not digits.isdigit():
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def is_valid_aadhaar(raw: str) -> bool:
    """Validate a 12-digit Indian Aadhaar number (leading digit 2-9 + Verhoeff)."""
    digits = raw.replace(" ", "").replace("-", "")
    if len(digits) != 12 or not digits.isdigit():
        return False
    if digits[0] not in "23456789":
        return False
    return is_valid_verhoeff(digits)


def is_valid_ssn(raw: str) -> bool:
    """Validate a US SSN in `AAA-GG-SSSS` format against SSA allocation rules."""
    parts = raw.split("-")
    if len(parts) != 3:
        return False
    area, group, serial = parts
    if len(area) != 3 or len(group) != 2 or len(serial) != 4:
        return False
    if not (area.isdigit() and group.isdigit() and serial.isdigit()):
        return False
    area_num = int(area)
    if area_num == 0 or area_num == 666 or area_num >= 900:
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


class RedactionMatch(BaseModel):
    """Metadata describing a single redacted PII or secret match."""

    model_config = ConfigDict(frozen=True)

    pii_type: PIIType
    masked_preview: str
    hmac_digest: str
    entropy: float | None = None


class RedactionResult(BaseModel):
    """Output of text redaction including masked text and match metadata."""

    model_config = ConfigDict(frozen=True)

    redacted_text: str
    matches: tuple[RedactionMatch, ...] = ()


_PEM_BLOCK_RE = regex.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_HEADER_RE = regex.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_DB_URL_RE = regex.compile(
    r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql)://[^:\s/]+:[^@\s/]+@[^\s\"'<>]+",
    regex.IGNORECASE,
)
_JWT_RE = regex.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_AWS_KEY_RE = regex.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GITHUB_TOKEN_RE = regex.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")
_STRIPE_KEY_RE = regex.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")
_JSON_PASSWORD_RE = regex.compile(
    r'("(?:password|passwd)"\s*:\s*")([^"]+)(")',
    regex.IGNORECASE,
)
_GENERIC_SECRET_RE = regex.compile(
    r"(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|"
    r"""client[_-]?secret|auth[_-]?token)\s*[:=]\s*["']?)"""
    r"""([A-Za-z0-9_\-/+=]{12,})(["']?)""",
    regex.IGNORECASE,
)
_CREDIT_CARD_RE = regex.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_AADHAAR_RE = regex.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")
_SSN_RE = regex.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_EMAIL_RE = regex.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

_SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
    }
)

_SENSITIVE_DICT_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "access_token",
        "refresh_token",
    }
)

_MIN_SECRET_ENTROPY = 3.3


class PIIRedactor:
    """Scrubs PII and credentials from text, headers, structures, and findings."""

    def __init__(
        self,
        *,
        hmac_key: bytes | str | None = None,
        regex_timeout: float = 0.5,
    ) -> None:
        if hmac_key is None:
            self._hmac_key = secrets.token_bytes(32)
        elif isinstance(hmac_key, str):
            self._hmac_key = hmac_key.encode("utf-8")
        else:
            self._hmac_key = hmac_key
        self.regex_timeout = regex_timeout

    def _hmac_digest(self, value: str) -> str:
        return hmac.new(self._hmac_key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]

    def redact_text(self, text: str) -> RedactionResult:
        """Redact sensitive tokens and PII from `text`, preserving masked previews."""
        if not text:
            return RedactionResult(redacted_text=text, matches=())

        matches: list[RedactionMatch] = []
        current = text

        def _replace_simple(pattern: regex.Pattern[str], pii_type: PIIType, src: str) -> str:
            def _cb(m: regex.Match[str]) -> str:
                raw = m.group(0)
                digest = self._hmac_digest(raw)
                masked = f"[REDACTED:{pii_type.value}:hmac:{digest}]"
                matches.append(
                    RedactionMatch(pii_type=pii_type, masked_preview=masked, hmac_digest=digest)
                )
                return masked

            return pattern.sub(_cb, src, timeout=self.regex_timeout)

        # 1. PEM private keys (full blocks first, then orphan headers)
        current = _replace_simple(_PEM_BLOCK_RE, PIIType.PRIVATE_KEY, current)
        current = _replace_simple(_PEM_HEADER_RE, PIIType.PRIVATE_KEY, current)

        # 2. Database URLs with embedded credentials
        current = _replace_simple(_DB_URL_RE, PIIType.DATABASE_URL, current)

        # 3. JWTs
        current = _replace_simple(_JWT_RE, PIIType.JWT, current)

        # 4. High-confidence token prefixes
        current = _replace_simple(_AWS_KEY_RE, PIIType.AWS_ACCESS_KEY, current)
        current = _replace_simple(_GITHUB_TOKEN_RE, PIIType.GITHUB_TOKEN, current)
        current = _replace_simple(_STRIPE_KEY_RE, PIIType.STRIPE_KEY, current)

        # 5. JSON password fields
        def _cb_json_password(m: regex.Match[str]) -> str:
            val = m.group(2)
            if val.startswith("[REDACTED:"):
                return m.group(0)
            digest = self._hmac_digest(val)
            masked = f"[REDACTED:PASSWORD:hmac:{digest}]"
            matches.append(
                RedactionMatch(
                    pii_type=PIIType.PASSWORD,
                    masked_preview=masked,
                    hmac_digest=digest,
                )
            )
            return f"{m.group(1)}{masked}{m.group(3)}"

        current = _JSON_PASSWORD_RE.sub(_cb_json_password, current, timeout=self.regex_timeout)

        # 6. Generic secret assignments gated by Shannon entropy
        def _cb_generic_secret(m: regex.Match[str]) -> str:
            val = m.group(2)
            ent = shannon_entropy(val)
            if ent < _MIN_SECRET_ENTROPY:
                return m.group(0)
            digest = self._hmac_digest(val)
            masked = f"[REDACTED:GENERIC_SECRET:hmac:{digest}]"
            matches.append(
                RedactionMatch(
                    pii_type=PIIType.GENERIC_SECRET,
                    masked_preview=masked,
                    hmac_digest=digest,
                    entropy=round(ent, 3),
                )
            )
            return f"{m.group(1)}{masked}{m.group(3)}"

        current = _GENERIC_SECRET_RE.sub(_cb_generic_secret, current, timeout=self.regex_timeout)

        # 7. Credit card numbers (Luhn validated)
        def _cb_credit_card(m: regex.Match[str]) -> str:
            raw = m.group(0)
            digits = raw.replace(" ", "").replace("-", "")
            if not is_valid_luhn(digits):
                return raw
            digest = self._hmac_digest(digits)
            masked = f"{digits[:4]}-XXXX-XXXX-{digits[-4:]} [hmac:{digest}]"
            matches.append(
                RedactionMatch(
                    pii_type=PIIType.CREDIT_CARD,
                    masked_preview=masked,
                    hmac_digest=digest,
                )
            )
            return masked

        current = _CREDIT_CARD_RE.sub(_cb_credit_card, current, timeout=self.regex_timeout)

        # 8. Aadhaar numbers (Verhoeff validated)
        def _cb_aadhaar(m: regex.Match[str]) -> str:
            raw = m.group(0)
            digits = raw.replace(" ", "").replace("-", "")
            if not is_valid_aadhaar(digits):
                return raw
            digest = self._hmac_digest(digits)
            masked = f"XXXX-XXXX-{digits[-4:]} [hmac:{digest}]"
            matches.append(
                RedactionMatch(
                    pii_type=PIIType.AADHAAR,
                    masked_preview=masked,
                    hmac_digest=digest,
                )
            )
            return masked

        current = _AADHAAR_RE.sub(_cb_aadhaar, current, timeout=self.regex_timeout)

        # 9. US SSNs (SSA allocation rules)
        def _cb_ssn(m: regex.Match[str]) -> str:
            raw = m.group(0)
            if not is_valid_ssn(raw):
                return raw
            digits = raw.replace("-", "")
            digest = self._hmac_digest(digits)
            masked = f"XXX-XX-{digits[-4:]} [hmac:{digest}]"
            matches.append(
                RedactionMatch(
                    pii_type=PIIType.SSN,
                    masked_preview=masked,
                    hmac_digest=digest,
                )
            )
            return masked

        current = _SSN_RE.sub(_cb_ssn, current, timeout=self.regex_timeout)

        # 10. Email addresses
        def _cb_email(m: regex.Match[str]) -> str:
            raw = m.group(0)
            local = m.group(1)
            domain = m.group(2)
            digest = self._hmac_digest(raw.lower())
            masked = f"{local[0]}***@{domain} [hmac:{digest}]"
            matches.append(
                RedactionMatch(
                    pii_type=PIIType.EMAIL,
                    masked_preview=masked,
                    hmac_digest=digest,
                )
            )
            return masked

        current = _EMAIL_RE.sub(_cb_email, current, timeout=self.regex_timeout)

        return RedactionResult(redacted_text=current, matches=tuple(matches))

    def redact_headers(
        self, headers: dict[str, str]
    ) -> tuple[dict[str, str], list[RedactionMatch]]:
        """Redact sensitive auth/cookie headers and scan remaining header values."""
        redacted: dict[str, str] = {}
        collected: list[RedactionMatch] = []

        for key, value in headers.items():
            if key.lower() in _SENSITIVE_HEADER_NAMES and value:
                if value.startswith("[REDACTED:"):
                    redacted[key] = value
                else:
                    digest = self._hmac_digest(value)
                    masked = f"[REDACTED:HEADER:hmac:{digest}]"
                    redacted[key] = masked
                    collected.append(
                        RedactionMatch(
                            pii_type=PIIType.SENSITIVE_HEADER,
                            masked_preview=masked,
                            hmac_digest=digest,
                        )
                    )
            else:
                res = self.redact_text(value)
                redacted[key] = res.redacted_text
                collected.extend(res.matches)

        return redacted, collected

    def redact_value(self, value: Any) -> tuple[Any, list[RedactionMatch]]:
        """Recursively redact strings inside dicts, lists, and tuples."""
        if isinstance(value, str):
            res = self.redact_text(value)
            return res.redacted_text, list(res.matches)

        if isinstance(value, dict):
            str_key_dict = {str(k): v for k, v in value.items()}
            return self.redact_mapping(str_key_dict)

        if isinstance(value, list):
            out_list: list[Any] = []
            collected_list: list[RedactionMatch] = []
            for item in value:
                redacted_item, item_matches = self.redact_value(item)
                out_list.append(redacted_item)
                collected_list.extend(item_matches)
            return out_list, collected_list

        if isinstance(value, tuple):
            out_items: list[Any] = []
            collected_tuple: list[RedactionMatch] = []
            for item in value:
                redacted_item, item_matches = self.redact_value(item)
                out_items.append(redacted_item)
                collected_tuple.extend(item_matches)
            return tuple(out_items), collected_tuple

        return value, []

    def redact_mapping(self, data: dict[str, Any]) -> tuple[dict[str, Any], list[RedactionMatch]]:
        """Recursively redact values in a mapping, including explicit secret keys."""
        redacted: dict[str, Any] = {}
        collected: list[RedactionMatch] = []

        for key, value in data.items():
            lower_key = key.lower()
            if (
                lower_key in _SENSITIVE_DICT_KEYS
                and isinstance(value, str)
                and value
                and not value.startswith("[REDACTED:")
            ):
                pii_type = (
                    PIIType.PASSWORD
                    if lower_key in {"password", "passwd"}
                    else PIIType.GENERIC_SECRET
                )
                digest = self._hmac_digest(value)
                masked = f"[REDACTED:{pii_type.value}:hmac:{digest}]"
                redacted[key] = masked
                collected.append(
                    RedactionMatch(
                        pii_type=pii_type,
                        masked_preview=masked,
                        hmac_digest=digest,
                    )
                )
            else:
                redacted_val, val_matches = self.redact_value(value)
                redacted[key] = redacted_val
                collected.extend(val_matches)

        return redacted, collected

    def redact_transaction(
        self, tx: HttpTransaction
    ) -> tuple[HttpTransaction, list[RedactionMatch]]:
        """Redact URL, headers, and request/response previews on an HttpTransaction."""
        collected: list[RedactionMatch] = []

        url_res = self.redact_text(tx.url)
        collected.extend(url_res.matches)

        req_hdrs, req_hdr_matches = self.redact_headers(tx.request_headers)
        collected.extend(req_hdr_matches)

        req_body_res = self.redact_text(tx.request_body_preview)
        collected.extend(req_body_res.matches)

        resp_hdrs, resp_hdr_matches = self.redact_headers(tx.response_headers)
        collected.extend(resp_hdr_matches)

        resp_body_res = self.redact_text(tx.response_body_preview)
        collected.extend(resp_body_res.matches)

        redacted_tx = tx.model_copy(
            update={
                "url": url_res.redacted_text,
                "request_headers": req_hdrs,
                "request_body_preview": req_body_res.redacted_text,
                "response_headers": resp_hdrs,
                "response_body_preview": resp_body_res.redacted_text,
            }
        )
        return redacted_tx, collected

    def redact_evidence(self, evidence: Evidence) -> tuple[Evidence, list[RedactionMatch]]:
        """Redact summary, transactions, and details on an Evidence object."""
        collected: list[RedactionMatch] = []

        summary_res = self.redact_text(evidence.summary)
        collected.extend(summary_res.matches)

        redacted_txs: list[HttpTransaction] = []
        for tx in evidence.transactions:
            redacted_tx, tx_matches = self.redact_transaction(tx)
            redacted_txs.append(redacted_tx)
            collected.extend(tx_matches)

        redacted_details, detail_matches = self.redact_mapping(evidence.details)
        collected.extend(detail_matches)

        redacted_ev = evidence.model_copy(
            update={
                "summary": summary_res.redacted_text,
                "transactions": tuple(redacted_txs),
                "details": redacted_details,
            }
        )
        return redacted_ev, collected

    def redact_finding(self, finding: Finding) -> Finding:
        """Return a copy of `finding` with all PII/credentials redacted."""
        title_res = self.redact_text(finding.title)
        desc_res = self.redact_text(finding.description)
        redacted_ev, _ = self.redact_evidence(finding.evidence)

        return finding.model_copy(
            update={
                "title": title_res.redacted_text,
                "description": desc_res.redacted_text,
                "evidence": redacted_ev,
            }
        )
