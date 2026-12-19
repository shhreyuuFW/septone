"""Self-contained, offline-ready single-file HTML5 report exporter."""

from __future__ import annotations

import html
from pathlib import Path

from septone import APP_NAME, __version__
from septone.compliance.mapper import ControlReferenceMapper
from septone.models.finding import (
    CONFIDENCE_RANK,
    SEVERITY_RANK,
    Finding,
    HttpTransaction,
    Severity,
)
from septone.models.scan import ScanResult
from septone.security.redactor import PIIRedactor

_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)

_HONEST_COMPLIANCE_DISCLAIMER = (
    "Control references map technical findings to industry standards for engineering triage "
    "and do not constitute automated regulatory certification."
)

_CSS = """
:root {
  color-scheme: dark;
  --bg: #0f172a;
  --surface: #1e293b;
  --surface-alt: #0b1220;
  --border: #334155;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --critical: #ef4444;
  --high: #f97316;
  --medium: #eab308;
  --low: #3b82f6;
  --info: #64748b;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  font-size: 14px;
}
.container {
  max-width: 1180px;
  margin: 0 auto;
  padding: 24px 20px 48px;
}
header.report-header {
  border-bottom: 1px solid var(--border);
  padding-bottom: 16px;
  margin-bottom: 24px;
}
header.report-header h1 {
  margin: 0 0 8px;
  font-size: 24px;
  letter-spacing: -0.02em;
}
.subtitle {
  color: var(--muted);
  font-size: 13px;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px;
  margin-top: 16px;
}
.meta-item {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
}
.meta-label {
  color: var(--muted);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.meta-value {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  word-break: break-all;
  margin-top: 2px;
}
h2 {
  font-size: 17px;
  margin: 28px 0 12px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 6px;
}
.summary-cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 12px;
}
.sev-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-top: 4px solid var(--info);
  border-radius: 8px;
  padding: 12px;
  text-align: center;
}
.sev-card.sev-critical { border-top-color: var(--critical); }
.sev-card.sev-high { border-top-color: var(--high); }
.sev-card.sev-medium { border-top-color: var(--medium); }
.sev-card.sev-low { border-top-color: var(--low); }
.sev-card.sev-info { border-top-color: var(--info); }
.sev-count {
  font-size: 28px;
  font-weight: 700;
}
.sev-name {
  font-size: 11px;
  text-transform: uppercase;
  color: var(--muted);
  letter-spacing: 0.06em;
}
.disclaimer {
  background: var(--surface);
  border-left: 3px solid var(--accent);
  padding: 10px 14px;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 12px;
  border-radius: 0 6px 6px 0;
}
table.ctrl-table {
  width: 100%;
  border-collapse: collapse;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  font-size: 13px;
}
table.ctrl-table th, table.ctrl-table td {
  padding: 8px 12px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
}
table.ctrl-table th {
  background: var(--surface-alt);
  color: var(--muted);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
table.ctrl-table tr:last-child td { border-bottom: none; }
.chip {
  display: inline-block;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 2px 7px;
  font-size: 11px;
  margin: 2px 4px 2px 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 14px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
}
.filter-btn {
  background: var(--surface-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 5px 11px;
  font-size: 12px;
  cursor: pointer;
}
.filter-btn.active {
  background: var(--accent);
  color: #0b1220;
  border-color: var(--accent);
  font-weight: 600;
}
.search-input {
  flex: 1 1 220px;
  background: var(--surface-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 10px;
  font-size: 13px;
}
.finding-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 4px solid var(--info);
  border-radius: 8px;
  margin-bottom: 12px;
  overflow: hidden;
}
.finding-card.sev-critical { border-left-color: var(--critical); }
.finding-card.sev-high { border-left-color: var(--high); }
.finding-card.sev-medium { border-left-color: var(--medium); }
.finding-card.sev-low { border-left-color: var(--low); }
.finding-card.sev-info { border-left-color: var(--info); }
.finding-card.hidden { display: none; }
.finding-card summary {
  cursor: pointer;
  padding: 12px 14px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  list-style: none;
}
.finding-card summary::-webkit-details-marker { display: none; }
.badge {
  display: inline-block;
  border-radius: 4px;
  padding: 2px 7px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.badge-critical { background: var(--critical); color: #fff; }
.badge-high { background: var(--high); color: #0b1220; }
.badge-medium { background: var(--medium); color: #0b1220; }
.badge-low { background: var(--low); color: #fff; }
.badge-info { background: var(--info); color: #fff; }
.badge-muted {
  background: var(--surface-alt);
  color: var(--muted);
  border: 1px solid var(--border);
}
.finding-title { font-weight: 600; font-size: 14px; }
.finding-endpoint {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  color: var(--muted);
  margin-left: auto;
  word-break: break-all;
}
.finding-body {
  padding: 12px 14px 14px;
  border-top: 1px solid var(--border);
  background: var(--surface-alt);
}
.field-row { margin-bottom: 10px; }
.field-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  margin-bottom: 3px;
}
pre.code-block {
  background: #020617;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 12px;
  margin: 4px 0 8px;
}
.error-list {
  background: #450a0a;
  border: 1px solid #991b1b;
  border-radius: 8px;
  padding: 12px 16px;
  color: #fecaca;
}
.empty-state {
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: 8px;
  padding: 20px;
  text-align: center;
  color: var(--muted);
}
@media print {
  :root { color-scheme: light; }
  body { background: #fff; color: #111827; }
  .container { max-width: 100%; padding: 0; }
  .filter-bar { display: none !important; }
  .meta-item, .sev-card, table.ctrl-table, .finding-card, .disclaimer {
    background: #fff !important;
    color: #111827 !important;
    border-color: #cbd5e1 !important;
  }
  .finding-body, table.ctrl-table th, .chip, .badge-muted, pre.code-block {
    background: #f8fafc !important;
    color: #111827 !important;
    border-color: #cbd5e1 !important;
  }
  .finding-card { break-inside: avoid; page-break-inside: avoid; }
  details.finding-card > .finding-body { display: block !important; }
  .meta-label, .sev-name, .subtitle, .field-label, .finding-endpoint { color: #475569 !important; }
}
"""

_JS = """
(function () {
  var activeSeverity = 'all';
  var searchInput = document.getElementById('finding-search');
  var buttons = document.querySelectorAll('.filter-btn[data-filter]');
  var cards = document.querySelectorAll('.finding-card');
  var counter = document.getElementById('visible-count');

  function applyFilters() {
    var query = searchInput ? searchInput.value.trim().toLowerCase() : '';
    var shown = 0;
    for (var i = 0; i < cards.length; i++) {
      var card = cards[i];
      var sev = card.getAttribute('data-severity') || '';
      var haystack = card.getAttribute('data-search') || '';
      var sevMatch = (activeSeverity === 'all') || (sev === activeSeverity);
      var textMatch = (query === '') || (haystack.indexOf(query) !== -1);
      if (sevMatch && textMatch) {
        card.classList.remove('hidden');
        shown++;
      } else {
        card.classList.add('hidden');
      }
    }
    if (counter) {
      counter.textContent = shown + ' of ' + cards.length + ' findings shown';
    }
  }

  for (var b = 0; b < buttons.length; b++) {
    buttons[b].addEventListener('click', function () {
      activeSeverity = this.getAttribute('data-filter') || 'all';
      for (var k = 0; k < buttons.length; k++) {
        buttons[k].classList.remove('active');
      }
      this.classList.add('active');
      applyFilters();
    });
  }

  if (searchInput) {
    searchInput.addEventListener('input', applyFilters);
  }
  applyFilters();
})();
"""


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _render_transactions(transactions: tuple[HttpTransaction, ...]) -> str:
    if not transactions:
        return ""
    blocks: list[str] = ['<div class="field-row"><div class="field-label">HTTP Evidence</div>']
    for idx, tx in enumerate(transactions, start=1):
        hdr = (
            f"#{idx} {_esc(tx.method)} {_esc(tx.url)} "
            f"— HTTP {_esc(tx.status_code)} ({tx.elapsed_ms:.1f} ms)"
        )
        blocks.append(f'<div class="field-label">{hdr}</div>')
        if tx.request_body_preview:
            blocks.append(
                f'<pre class="code-block">Request:\n{_esc(tx.request_body_preview)}</pre>'
            )
        if tx.response_body_preview:
            blocks.append(
                f'<pre class="code-block">Response:\n{_esc(tx.response_body_preview)}</pre>'
            )
    blocks.append("</div>")
    return "\n".join(blocks)


def _render_finding_card(finding: Finding) -> str:
    sev = finding.severity.value
    search_blob = " ".join(
        (
            finding.rule_id,
            finding.title,
            finding.endpoint,
            finding.method,
            finding.cwe_id,
            finding.description,
            finding.evidence.summary,
        )
    ).lower()

    meta_chips: list[str] = [
        f'<span class="chip">CWE: {_esc(finding.cwe_id)}</span>',
        f'<span class="chip">Rule: {_esc(finding.rule_id)}</span>',
        f'<span class="chip">Protocol: {_esc(finding.protocol.value)}</span>',
        f'<span class="chip">Operation: {_esc(finding.operation_id)}</span>',
        f'<span class="chip">Fingerprint: {_esc(finding.fingerprint)}</span>',
    ]
    if finding.cvss_score is not None:
        cvss_text = f"CVSS: {finding.cvss_score:.1f}"
        if finding.cvss_vector:
            cvss_text = f"{cvss_text} ({finding.cvss_vector})"
        meta_chips.append(f'<span class="chip">{_esc(cvss_text)}</span>')

    ref_chips = "".join(
        f'<span class="chip">{_esc(ref.framework)}: {_esc(ref.control_id)} — '
        f"{_esc(ref.title)}</span>"
        for ref in finding.control_references
    )
    refs_section = (
        f'<div class="field-row"><div class="field-label">Control Reference Mapping</div>'
        f"<div>{ref_chips}</div></div>"
        if ref_chips
        else ""
    )

    tx_section = _render_transactions(finding.evidence.transactions)

    return (
        f'<details class="finding-card sev-{_esc(sev)}" '
        f'data-severity="{_esc(sev)}" data-search="{_esc(search_blob)}">'
        "<summary>"
        f'<span class="badge badge-{_esc(sev)}">{_esc(sev)}</span>'
        f'<span class="badge badge-muted">{_esc(finding.confidence.value)}</span>'
        f'<span class="badge badge-muted">{_esc(finding.triage_state.value)}</span>'
        f'<span class="finding-title">{_esc(finding.title)}</span>'
        f'<span class="finding-endpoint">{_esc(finding.method)} {_esc(finding.endpoint)}</span>'
        "</summary>"
        '<div class="finding-body">'
        f'<div class="field-row">{"".join(meta_chips)}</div>'
        f'<div class="field-row"><div class="field-label">Description</div>'
        f"<div>{_esc(finding.description)}</div></div>"
        f'<div class="field-row"><div class="field-label">Evidence Summary</div>'
        f'<pre class="code-block">{_esc(finding.evidence.summary)}</pre></div>'
        f"{tx_section}"
        f'<div class="field-row"><div class="field-label">Remediation</div>'
        f"<div>{_esc(finding.remediation)}</div></div>"
        f"{refs_section}"
        "</div>"
        "</details>"
    )


def render_html_report(
    result: ScanResult,
    *,
    redactor: PIIRedactor | None = None,
) -> str:
    """Render a ScanResult as a self-contained, XSS-safe, print-ready HTML5 document."""
    active_redactor = redactor or PIIRedactor()
    mapper = ControlReferenceMapper()

    processed_findings = [
        active_redactor.redact_finding(mapper.enrich_finding(finding))
        for finding in result.findings
    ]
    processed_findings.sort(
        key=lambda f: (
            -SEVERITY_RANK[f.severity],
            -CONFIDENCE_RANK[f.confidence],
            f.rule_id,
            f.endpoint,
        )
    )

    safe_target = active_redactor.redact_text(result.target_base_url).redacted_text
    safe_errors = [active_redactor.redact_text(err).redacted_text for err in result.errors]

    severity_counts: dict[str, int] = {sev.value: 0 for sev in _SEVERITY_ORDER}
    for finding in processed_findings:
        severity_counts[finding.severity.value] += 1

    summary_cards_html = "\n".join(
        f'<div class="sev-card sev-{_esc(sev.value)}">'
        f'<div class="sev-count">{severity_counts[sev.value]}</div>'
        f'<div class="sev-name">{_esc(sev.value)}</div>'
        "</div>"
        for sev in _SEVERITY_ORDER
    )

    framework_summary = mapper.summarize_by_framework(processed_findings)
    if framework_summary:
        ctrl_rows: list[str] = []
        for framework, ctrl_counts in framework_summary.items():
            chips = "".join(
                f'<span class="chip">{_esc(ctrl_id)} ({count})</span>'
                for ctrl_id, count in ctrl_counts.items()
            )
            ctrl_rows.append(
                f"<tr><td><strong>{_esc(framework)}</strong></td><td>{chips}</td></tr>"
            )
        compliance_html = (
            '<table class="ctrl-table">'
            "<thead><tr><th>Framework</th><th>Referenced Controls (Finding Count)</th></tr></thead>"
            f'<tbody>{"".join(ctrl_rows)}</tbody>'
            "</table>"
        )
    else:
        compliance_html = (
            '<div class="empty-state">No control references mapped for this scan.</div>'
        )

    if processed_findings:
        findings_html = "\n".join(_render_finding_card(f) for f in processed_findings)
    else:
        findings_html = '<div class="empty-state">No findings recorded for this scan.</div>'

    errors_html = ""
    if safe_errors:
        error_items = "".join(f"<li>{_esc(err)}</li>" for err in safe_errors)
        errors_html = (
            f'<h2>Scan Errors ({len(safe_errors)})</h2>'
            f'<ul class="error-list">{error_items}</ul>'
        )

    filter_buttons = "".join(
        f'<button type="button" class="filter-btn" data-filter="{_esc(sev.value)}">'
        f"{_esc(sev.value.title())} ({severity_counts[sev.value]})</button>"
        for sev in _SEVERITY_ORDER
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
<title>{_esc(APP_NAME)} Report — {_esc(safe_target)}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="container">
  <header class="report-header">
    <h1>{_esc(APP_NAME)} Security Assessment Report</h1>
    <div class="subtitle">
      Generated offline by {_esc(APP_NAME)} v{_esc(__version__)}
      &middot; Print this page to export a PDF.
    </div>
    <div class="meta-grid">
      <div class="meta-item">
        <div class="meta-label">Scan ID</div>
        <div class="meta-value">{_esc(result.scan_id)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Target</div>
        <div class="meta-value">{_esc(safe_target)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Safety Profile</div>
        <div class="meta-value">{_esc(result.safety_profile.value)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Operations Scanned</div>
        <div class="meta-value">{result.operations_scanned}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Started (UTC)</div>
        <div class="meta-value">{_esc(result.started_at.isoformat())}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Completed (UTC)</div>
        <div class="meta-value">{_esc(result.completed_at.isoformat())}</div>
      </div>
    </div>
  </header>

  <section>
    <h2>Executive Summary</h2>
    <div class="summary-cards">
      {summary_cards_html}
    </div>
  </section>

  <section>
    <h2>Control Reference Mapping</h2>
    <div class="disclaimer">{_esc(_HONEST_COMPLIANCE_DISCLAIMER)}</div>
    {compliance_html}
  </section>

  <section>
    <h2>Findings ({len(processed_findings)})</h2>
    <div class="filter-bar">
      <button type="button" class="filter-btn active" data-filter="all">
        All ({len(processed_findings)})
      </button>
      {filter_buttons}
      <input type="search" id="finding-search" class="search-input"
             placeholder="Filter by rule, endpoint, CWE, or keyword..."
             aria-label="Filter findings">
      <span id="visible-count" class="subtitle"></span>
    </div>
    {findings_html}
  </section>

  {errors_html}
</div>
<script>{_JS}</script>
</body>
</html>
"""


def write_html_report(
    result: ScanResult,
    output_path: Path,
    *,
    redactor: PIIRedactor | None = None,
) -> Path:
    """Write a self-contained offline HTML5 report to disk as UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(result, redactor=redactor), encoding="utf-8")
    return output_path
