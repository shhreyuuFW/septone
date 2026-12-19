"""Control Reference Mapper for regulatory and security standard alignment.

Maps technical CWE identifiers to Control References across OWASP API Security
Top 10 (2023), OWASP ASVS v4.0.3, PCI-DSS v4.0, GDPR Art. 32, India DPDP Act 2023,
and ISO/IEC 27001:2022 (control IDs and short titles only). Septone provides
control mapping for engineering prioritization, never automated certification.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence

from septone.models.finding import ControlReference, Finding
from septone.scoring.cvss import RULE_DEFAULT_CVSS, CvssError, score_cvss

_FW_OWASP_API = "OWASP API Top 10 (2023)"
_FW_ASVS = "OWASP ASVS v4.0.3"
_FW_PCI = "PCI-DSS v4.0"
_FW_GDPR = "GDPR"
_FW_DPDP = "India DPDP Act 2023"
_FW_ISO = "ISO/IEC 27001:2022"


def _ref(framework: str, control_id: str, title: str) -> ControlReference:
    return ControlReference(framework=framework, control_id=control_id, title=title)


_CWE_CONTROL_MAP: dict[str, tuple[ControlReference, ...]] = {
    "CWE-639": (
        _ref(_FW_OWASP_API, "API1:2023", "Broken Object Level Authorization"),
        _ref(_FW_ASVS, "V4.2.1", "Operation Level Access Control"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.3", "Information access restriction"),
    ),
    "CWE-306": (
        _ref(_FW_OWASP_API, "API2:2023", "Broken Authentication"),
        _ref(_FW_ASVS, "V2.1.1", "Authentication Verification Requirements"),
        _ref(_FW_PCI, "8.2.1", "Strong user identification and authentication"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.5", "Secure authentication"),
    ),
    "CWE-287": (
        _ref(_FW_OWASP_API, "API2:2023", "Broken Authentication"),
        _ref(_FW_ASVS, "V2.2.1", "General Authenticator Requirements"),
        _ref(_FW_PCI, "8.3.1", "Strong authentication for all user access"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.5", "Secure authentication"),
    ),
    "CWE-347": (
        _ref(_FW_OWASP_API, "API2:2023", "Broken Authentication"),
        _ref(_FW_ASVS, "V3.5.3", "Token Validation and Cryptographic Signature"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.24", "Use of cryptography"),
    ),
    "CWE-213": (
        _ref(_FW_OWASP_API, "API3:2023", "Broken Object Property Level Authorization"),
        _ref(_FW_ASVS, "V4.1.3", "Principle of Least Privilege Data Exposure"),
        _ref(_FW_PCI, "3.5.1", "Protect stored account data"),
        _ref(_FW_GDPR, "Art. 25", "Data protection by design and by default"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.12", "Data leakage prevention"),
    ),
    "CWE-915": (
        _ref(_FW_OWASP_API, "API3:2023", "Broken Object Property Level Authorization"),
        _ref(_FW_ASVS, "V4.1.5", "Prevent Mass Assignment"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.3", "Information access restriction"),
    ),
    "CWE-200": (
        _ref(_FW_OWASP_API, "API3:2023", "Broken Object Property Level Authorization"),
        _ref(_FW_ASVS, "V8.3.4", "Sensitive Data Protection in Responses"),
        _ref(_FW_PCI, "3.4.1", "Mask PAN when displayed"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.12", "Data leakage prevention"),
    ),
    "CWE-400": (
        _ref(_FW_OWASP_API, "API4:2023", "Unrestricted Resource Consumption"),
        _ref(_FW_ASVS, "V13.1.4", "Rate Limiting and Resource Quotas"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Ensure ongoing availability and resilience"),
        _ref(_FW_ISO, "A.8.6", "Capacity management"),
    ),
    "CWE-770": (
        _ref(_FW_OWASP_API, "API4:2023", "Unrestricted Resource Consumption"),
        _ref(_FW_ASVS, "V11.1.4", "Anti-Automation and Allocation Limits"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Ensure ongoing availability and resilience"),
        _ref(_FW_ISO, "A.8.6", "Capacity management"),
    ),
    "CWE-285": (
        _ref(_FW_OWASP_API, "API5:2023", "Broken Function Level Authorization"),
        _ref(_FW_ASVS, "V4.1.1", "Enforce Access Controls on Trusted Layer"),
        _ref(_FW_PCI, "7.2.1", "Restrict access by business need to know"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.5.15", "Access control"),
    ),
    "CWE-362": (
        _ref(_FW_OWASP_API, "API6:2023", "Unrestricted Access to Sensitive Business Flows"),
        _ref(_FW_ASVS, "V11.1.5", "Business Logic Race Condition Protection"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.28", "Secure coding"),
    ),
    "CWE-918": (
        _ref(_FW_OWASP_API, "API7:2023", "Server Side Request Forgery"),
        _ref(_FW_ASVS, "V12.6.1", "Outbound Request Target Allowlisting"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.22", "Segregation of networks"),
    ),
    "CWE-89": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V5.3.4", "Parameterized Database Queries"),
        _ref(_FW_PCI, "6.2.4", "Prevent injection flaws"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.28", "Secure coding"),
    ),
    "CWE-79": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V5.3.3", "Context-Aware Output Encoding"),
        _ref(_FW_PCI, "6.2.4", "Prevent cross-site scripting attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.28", "Secure coding"),
    ),
    "CWE-78": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V5.3.8", "OS Command Injection Prevention"),
        _ref(_FW_PCI, "6.2.4", "Prevent command injection flaws"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.28", "Secure coding"),
    ),
    "CWE-1336": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V5.2.5", "Server-Side Template Injection Prevention"),
        _ref(_FW_PCI, "6.2.4", "Prevent template injection flaws"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.28", "Secure coding"),
    ),
    "CWE-319": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V9.1.1", "Client Communication Security Requirements"),
        _ref(_FW_PCI, "4.2.1", "Protect PAN during transmission over open networks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.24", "Use of cryptography"),
    ),
    "CWE-522": (
        _ref(_FW_OWASP_API, "API2:2023", "Broken Authentication"),
        _ref(_FW_ASVS, "V3.4.1", "Cookie-Based Session Management"),
        _ref(_FW_PCI, "8.3.2", "Strong cryptography for authentication factors"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.5", "Secure authentication"),
    ),
    "CWE-1059": (
        _ref(_FW_OWASP_API, "API9:2023", "Improper Inventory Management"),
        _ref(_FW_ASVS, "V13.1.1", "Generic Web Service Security"),
        _ref(_FW_PCI, "6.3.2", "Maintain an inventory of bespoke software"),
        _ref(_FW_ISO, "A.8.9", "Configuration management"),
    ),
    "CWE-693": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V14.4.1", "HTTP Security Headers"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.9", "Configuration management"),
    ),
    "CWE-942": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V14.5.3", "Cross-Origin Resource Sharing Policy"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.22", "Segregation of networks"),
    ),
    "CWE-1004": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V3.4.2", "Session Cookie HttpOnly Attribute"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.5", "Secure authentication"),
    ),
    "CWE-614": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V3.4.1", "Session Cookie Secure Attribute"),
        _ref(_FW_PCI, "4.2.1", "Protect data during transmission"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.24", "Use of cryptography"),
    ),
    "CWE-1275": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V3.4.3", "Session Cookie SameSite Attribute"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.28", "Secure coding"),
    ),
    "CWE-209": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V7.4.1", "Generic Error Messages"),
        _ref(_FW_PCI, "6.2.4", "Prevent information disclosure"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.12", "Data leakage prevention"),
    ),
    "CWE-525": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V8.2.1", "Prevent Caching of Sensitive Data"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.12", "Data leakage prevention"),
    ),
    "CWE-1021": (
        _ref(_FW_OWASP_API, "API8:2023", "Security Misconfiguration"),
        _ref(_FW_ASVS, "V14.4.7", "Anti-Clickjacking Header Protection"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.9", "Configuration management"),
    ),
    "CWE-674": (
        _ref(_FW_OWASP_API, "API4:2023", "Unrestricted Resource Consumption"),
        _ref(_FW_ASVS, "V13.1.4", "Rate Limiting and Resource Quotas"),
        _ref(_FW_PCI, "6.2.4", "Prevent common software attacks"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_ISO, "A.8.6", "Capacity management"),
    ),
    "CWE-613": (
        _ref(_FW_OWASP_API, "API2:2023", "Broken Authentication"),
        _ref(_FW_ASVS, "V3.3.2", "Session Expiration and Timeout"),
        _ref(_FW_PCI, "8.2.8", "Re-authenticate after idle session timeout"),
        _ref(_FW_GDPR, "Art. 32", "Security of processing"),
        _ref(_FW_DPDP, "Sec. 8(5)", "Reasonable security safeguards"),
        _ref(_FW_ISO, "A.8.5", "Secure authentication"),
    ),
}


def _normalize_cwe(cwe_id: str) -> str:
    cleaned = cwe_id.strip().upper()
    if cleaned.startswith("CWE-"):
        return cleaned
    if cleaned.isdigit():
        return f"CWE-{cleaned}"
    return cleaned


class ControlReferenceMapper:
    """Maps findings to regulatory & industry security control references."""

    def map_cwe(self, cwe_id: str) -> tuple[ControlReference, ...]:
        """Return mapped control references for a given CWE identifier."""
        normalized = _normalize_cwe(cwe_id)
        return _CWE_CONTROL_MAP.get(normalized, ())

    def enrich_finding(self, finding: Finding) -> Finding:
        """Return a Finding enriched with CWE control references and default CVSS metadata."""
        mapped_refs = self.map_cwe(finding.cwe_id)

        merged_refs: list[ControlReference] = []
        seen: set[tuple[str, str]] = set()
        for ref in (*finding.control_references, *mapped_refs):
            key = (ref.framework, ref.control_id)
            if key not in seen:
                seen.add(key)
                merged_refs.append(ref)

        cvss_vector = finding.cvss_vector
        cvss_score = finding.cvss_score
        if cvss_vector is None and finding.rule_id in RULE_DEFAULT_CVSS:
            cvss_vector = RULE_DEFAULT_CVSS[finding.rule_id]
        if cvss_vector is not None and cvss_score is None:
            try:
                cvss_score = score_cvss(cvss_vector).base_score
            except CvssError:
                cvss_score = None

        return finding.model_copy(
            update={
                "control_references": tuple(merged_refs),
                "cvss_vector": cvss_vector,
                "cvss_score": cvss_score,
            }
        )

    def summarize_by_framework(
        self,
        findings: Sequence[Finding],
    ) -> dict[str, dict[str, int]]:
        """Aggregate distinct finding counts by framework and control reference ID."""
        counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for finding in findings:
            seen_per_finding: set[tuple[str, str]] = set()
            for ref in finding.control_references:
                key = (ref.framework, ref.control_id)
                if key in seen_per_finding:
                    continue
                seen_per_finding.add(key)
                counts[ref.framework][ref.control_id] += 1

        return {
            framework: dict(sorted(ctrl_counts.items()))
            for framework, ctrl_counts in sorted(counts.items())
        }
