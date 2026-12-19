"""CVSS v3.1 and v4.0 vector parsing and base score calculation."""

from __future__ import annotations

import math
from dataclasses import dataclass

from septone.models.finding import Severity


class CvssError(ValueError):
    """Raised when a CVSS vector string is malformed or contains invalid metrics."""


@dataclass(frozen=True, slots=True)
class CvssScore:
    """Calculated CVSS vector score and mapped severity."""

    version: str
    vector: str
    base_score: float
    severity: Severity


RULE_DEFAULT_CVSS: dict[str, str] = {
    "SPT-AUTH-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "SPT-AUTH-002": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "SPT-BOLA-001": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "SPT-BFLA-001": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L",
    "SPT-SQLI-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "SPT-SSTI-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "SPT-CMDI-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "SPT-XSS-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "SPT-SSRF-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
    "SPT-MASS-001": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
    "SPT-PII-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "SPT-HEADERS-001": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "SPT-SPEC-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "SPT-SPEC-002": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
    "SPT-SPEC-003": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "SPT-SPEC-004": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "SPT-SPEC-005": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "SPT-SPEC-006": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "SPT-SPEC-007": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "SPT-SPEC-008": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "SPT-GQL-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "SPT-GQL-002": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "SPT-GQL-003": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "SPT-GQL-004": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "SPT-GQL-005": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "SPT-GQL-VAL-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "SPT-GQL-VAL-002": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "SPT-GQL-VAL-003": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "SPT-GQL-VAL-004": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "SPT-GQL-VAL-005": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "SPT-JWT-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "SPT-JWT-002": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
    "SPT-JWT-003": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
    "SPT-JWT-004": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "SPT-JWT-005": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "SPT-JWT-006": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "SPT-OAUTH-001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "SPT-OAUTH-002": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "SPT-OAUTH-003": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "SPT-OAUTH-004": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
}

_CVSS31_REQUIRED: tuple[str, ...] = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_CVSS31_AV: dict[str, float] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS31_AC: dict[str, float] = {"L": 0.77, "H": 0.44}
_CVSS31_PR_U: dict[str, float] = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS31_PR_C: dict[str, float] = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS31_UI: dict[str, float] = {"N": 0.85, "R": 0.62}
_CVSS31_CIA: dict[str, float] = {"N": 0.0, "L": 0.22, "H": 0.56}
_CVSS31_S: frozenset[str] = frozenset({"U", "C"})

_CVSS40_REQUIRED: tuple[str, ...] = (
    "AV",
    "AC",
    "AT",
    "PR",
    "UI",
    "VC",
    "VI",
    "VA",
    "SC",
    "SI",
    "SA",
)
_CVSS40_ALLOWED: dict[str, dict[str, float]] = {
    "AV": {"N": 0.00, "A": 0.14, "L": 0.24, "P": 0.38},
    "AC": {"L": 0.00, "H": 0.12},
    "AT": {"N": 0.00, "P": 0.10},
    "PR": {"N": 0.00, "L": 0.11, "H": 0.21},
    "UI": {"N": 0.00, "P": 0.09, "A": 0.17},
    "VC": {"N": 0.0, "L": 0.30, "H": 0.78},
    "VI": {"N": 0.0, "L": 0.30, "H": 0.78},
    "VA": {"N": 0.0, "L": 0.30, "H": 0.78},
    "SC": {"N": 0.0, "L": 0.25, "H": 0.55},
    "SI": {"N": 0.0, "L": 0.25, "H": 0.55},
    "SA": {"N": 0.0, "L": 0.25, "H": 0.55},
}
_CVSS40_MAX_EXPL_PENALTY = 0.38 + 0.12 + 0.10 + 0.21 + 0.17
_CVSS40_MAX_V_IMP = 1.0 - (1.0 - 0.78) ** 3
_CVSS40_MAX_S_IMP = 1.0 - (1.0 - 0.55) ** 3


def severity_from_cvss(score: float) -> Severity:
    """Map a numeric CVSS base score (0.0-10.0) to Septone Severity."""
    if score < 0.0 or score > 10.0:
        raise CvssError(f"CVSS score out of valid range [0.0, 10.0]: {score}")
    if score == 0.0:
        return Severity.INFO
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL


def _roundup_cvss31(value: float) -> float:
    """Implement FIRST.org CVSS v3.1 Roundup specification without float drift."""
    int_input = round(value * 100_000)
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def _parse_vector_parts(vector: str, expected_prefix: str) -> dict[str, str]:
    stripped = vector.strip()
    if not stripped.startswith(expected_prefix):
        raise CvssError(f"Vector must start with '{expected_prefix}': {vector!r}")

    body = stripped[len(expected_prefix) :]
    if not body:
        raise CvssError(f"Vector contains no metrics: {vector!r}")

    metrics: dict[str, str] = {}
    for token in body.split("/"):
        if ":" not in token:
            raise CvssError(f"Malformed CVSS metric token {token!r} in {vector!r}")
        key, val = token.split(":", maxsplit=1)
        if not key or not val:
            raise CvssError(f"Empty metric key or value in {token!r}")
        if key in metrics:
            raise CvssError(f"Duplicate CVSS metric {key!r} in {vector!r}")
        metrics[key] = val
    return metrics


def calculate_cvss31(vector: str) -> CvssScore:
    """Parse and calculate a CVSS v3.1 base score per FIRST.org v3.1 formula."""
    metrics = _parse_vector_parts(vector, "CVSS:3.1/")

    missing = [key for key in _CVSS31_REQUIRED if key not in metrics]
    if missing:
        raise CvssError(f"Missing required CVSS v3.1 metrics: {', '.join(missing)}")

    av_key = metrics["AV"]
    ac_key = metrics["AC"]
    pr_key = metrics["PR"]
    ui_key = metrics["UI"]
    scope_key = metrics["S"]
    c_key = metrics["C"]
    i_key = metrics["I"]
    a_key = metrics["A"]

    if scope_key not in _CVSS31_S:
        raise CvssError(f"Invalid CVSS v3.1 Scope value: {scope_key!r}")
    if av_key not in _CVSS31_AV:
        raise CvssError(f"Invalid CVSS v3.1 AV value: {av_key!r}")
    if ac_key not in _CVSS31_AC:
        raise CvssError(f"Invalid CVSS v3.1 AC value: {ac_key!r}")
    if ui_key not in _CVSS31_UI:
        raise CvssError(f"Invalid CVSS v3.1 UI value: {ui_key!r}")
    for label, val_key in (("C", c_key), ("I", i_key), ("A", a_key)):
        if val_key not in _CVSS31_CIA:
            raise CvssError(f"Invalid CVSS v3.1 {label} value: {val_key!r}")

    pr_table = _CVSS31_PR_C if scope_key == "C" else _CVSS31_PR_U
    if pr_key not in pr_table:
        raise CvssError(f"Invalid CVSS v3.1 PR value: {pr_key!r}")

    av = _CVSS31_AV[av_key]
    ac = _CVSS31_AC[ac_key]
    pr = pr_table[pr_key]
    ui = _CVSS31_UI[ui_key]
    conf = _CVSS31_CIA[c_key]
    integ = _CVSS31_CIA[i_key]
    avail = _CVSS31_CIA[a_key]

    isc_base = 1.0 - ((1.0 - conf) * (1.0 - integ) * (1.0 - avail))
    if scope_key == "U":
        impact = 6.42 * isc_base
    else:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0.0:
        base_score = 0.0
    elif scope_key == "U":
        base_score = _roundup_cvss31(min(impact + exploitability, 10.0))
    else:
        base_score = _roundup_cvss31(min(1.08 * (impact + exploitability), 10.0))

    return CvssScore(
        version="3.1",
        vector=vector.strip(),
        base_score=base_score,
        severity=severity_from_cvss(base_score),
    )


def calculate_cvss40(vector: str) -> CvssScore:
    """Parse and calculate a CVSS v4.0 base score from the 11 mandatory base metrics."""
    metrics = _parse_vector_parts(vector, "CVSS:4.0/")

    missing = [key for key in _CVSS40_REQUIRED if key not in metrics]
    if missing:
        raise CvssError(f"Missing required CVSS v4.0 metrics: {', '.join(missing)}")

    for key in _CVSS40_REQUIRED:
        val = metrics[key]
        if val not in _CVSS40_ALLOWED[key]:
            raise CvssError(f"Invalid CVSS v4.0 {key} value: {val!r}")

    vc = _CVSS40_ALLOWED["VC"][metrics["VC"]]
    vi = _CVSS40_ALLOWED["VI"][metrics["VI"]]
    va = _CVSS40_ALLOWED["VA"][metrics["VA"]]
    sc = _CVSS40_ALLOWED["SC"][metrics["SC"]]
    si = _CVSS40_ALLOWED["SI"][metrics["SI"]]
    sa = _CVSS40_ALLOWED["SA"][metrics["SA"]]

    if vc == vi == va == sc == si == sa == 0.0:
        return CvssScore(
            version="4.0",
            vector=vector.strip(),
            base_score=0.0,
            severity=Severity.INFO,
        )

    v_imp = (1.0 - (1.0 - vc) * (1.0 - vi) * (1.0 - va)) / _CVSS40_MAX_V_IMP
    s_imp = (1.0 - (1.0 - sc) * (1.0 - si) * (1.0 - sa)) / _CVSS40_MAX_S_IMP

    raw_impact = 1.0 - (1.0 - 0.90 * v_imp) * (1.0 - 0.50 * s_imp)
    max_raw_impact = 1.0 - (1.0 - 0.90) * (1.0 - 0.50)
    impact_norm = raw_impact / max_raw_impact

    expl_penalty = (
        _CVSS40_ALLOWED["AV"][metrics["AV"]]
        + _CVSS40_ALLOWED["AC"][metrics["AC"]]
        + _CVSS40_ALLOWED["AT"][metrics["AT"]]
        + _CVSS40_ALLOWED["PR"][metrics["PR"]]
        + _CVSS40_ALLOWED["UI"][metrics["UI"]]
    )
    expl_factor = 1.0 - 0.65 * (expl_penalty / _CVSS40_MAX_EXPL_PENALTY)

    raw_score = 10.0 * impact_norm * expl_factor
    base_score = round(min(10.0, max(0.1, raw_score)), 1)

    return CvssScore(
        version="4.0",
        vector=vector.strip(),
        base_score=base_score,
        severity=severity_from_cvss(base_score),
    )


def score_cvss(vector: str) -> CvssScore:
    """Auto-detect CVSS v3.1 or v4.0 vector version and calculate its base score."""
    stripped = vector.strip()
    if stripped.startswith("CVSS:3.1/"):
        return calculate_cvss31(stripped)
    if stripped.startswith("CVSS:4.0/"):
        return calculate_cvss40(stripped)
    raise CvssError(f"Unsupported or invalid CVSS vector prefix: {vector!r}")
