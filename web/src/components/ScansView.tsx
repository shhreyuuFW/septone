import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, type SeptoneApiClient } from "../api/client";
import {
  SEVERITY_ORDER,
  TRIAGE_STATES,
  hasRole,
  type Finding,
  type PlatformRole,
  type ScanResult,
  type ScanSummary,
  type Severity,
  type TriageState,
} from "../types/api";

interface ScansViewProps {
  api: SeptoneApiClient;
  userRole: PlatformRole;
  initialScanId: string | null;
  onInitialScanConsumed: () => void;
}

const COMPLIANCE_DISCLAIMER =
  "Control references map technical findings to industry standards for engineering triage " +
  "and do not constitute automated regulatory certification.";

export function ScansView({
  api,
  userRole,
  initialScanId,
  onInitialScanConsumed,
}: ScansViewProps) {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [selectedScan, setSelectedScan] = useState<ScanResult | null>(null);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingScan, setLoadingScan] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [triageFilter, setTriageFilter] = useState<TriageState | "all">("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedFingerprint, setExpandedFingerprint] = useState<string | null>(null);

  const [triageDrafts, setTriageDrafts] = useState<Record<string, TriageState>>({});
  const [reasonDrafts, setReasonDrafts] = useState<Record<string, string>>({});
  const [savingFingerprint, setSavingFingerprint] = useState<string | null>(null);

  const canTriage = hasRole(userRole, "analyst");
  const canDelete = hasRole(userRole, "admin");

  const loadScans = useCallback(async () => {
    setLoadingList(true);
    setError(null);
    try {
      const items = await api.listScans();
      setScans(items);
      if (items.length > 0 && selectedScanId === null && initialScanId === null) {
        setSelectedScanId(items[0].scan_id);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load scans.");
    } finally {
      setLoadingList(false);
    }
  }, [api, selectedScanId, initialScanId]);

  useEffect(() => {
    void loadScans();
  }, [loadScans]);

  useEffect(() => {
    if (initialScanId !== null) {
      setSelectedScanId(initialScanId);
      onInitialScanConsumed();
    }
  }, [initialScanId, onInitialScanConsumed]);

  useEffect(() => {
    if (selectedScanId === null) {
      setSelectedScan(null);
      return;
    }
    let cancelled = false;
    setLoadingScan(true);
    setError(null);

    void api
      .getScan(selectedScanId)
      .then((result) => {
        if (cancelled) return;
        setSelectedScan(result);
        const nextStates: Record<string, TriageState> = {};
        for (const f of result.findings) {
          nextStates[f.fingerprint] = f.triage_state;
        }
        setTriageDrafts(nextStates);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(err instanceof ApiError ? err.detail : "Failed to load scan details.");
      })
      .finally(() => {
        if (!cancelled) setLoadingScan(false);
      });

    return () => {
      cancelled = true;
    };
  }, [api, selectedScanId]);

  const severityCounts = useMemo(() => {
    const counts: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    if (!selectedScan) return counts;
    for (const f of selectedScan.findings) {
      counts[f.severity] += 1;
    }
    return counts;
  }, [selectedScan]);

  const filteredFindings = useMemo(() => {
    if (!selectedScan) return [] as Finding[];
    const q = searchQuery.trim().toLowerCase();
    return selectedScan.findings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (triageFilter !== "all" && f.triage_state !== triageFilter) return false;
      if (q !== "") {
        const hay = `${f.rule_id} ${f.title} ${f.endpoint} ${f.cwe_id} ${f.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [selectedScan, severityFilter, triageFilter, searchQuery]);

  async function handleSaveTriage(finding: Finding) {
    const nextState = triageDrafts[finding.fingerprint] ?? finding.triage_state;
    const reason = reasonDrafts[finding.fingerprint] ?? "";
    setSavingFingerprint(finding.fingerprint);
    setError(null);
    try {
      const updated = await api.updateTriage(finding.fingerprint, {
        triage_state: nextState,
        reason,
      });
      setSelectedScan((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          findings: prev.findings.map((item) =>
            item.fingerprint === updated.fingerprint
              ? { ...item, triage_state: updated.triage_state }
              : item,
          ),
        };
      });
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to save triage update.");
    } finally {
      setSavingFingerprint(null);
    }
  }

  async function handleDeleteScan(scanId: string) {
    setError(null);
    try {
      await api.deleteScan(scanId);
      setSelectedScanId(null);
      setSelectedScan(null);
      await loadScans();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to delete scan.");
    }
  }

  return (
    <div className="split-layout">
      <aside className="card">
        <div className="row-between">
          <h2 style={{ margin: 0, fontSize: 16 }}>Scans</h2>
          <button type="button" className="btn btn-sm" onClick={() => void loadScans()}>
            Refresh
          </button>
        </div>
        {loadingList && <p className="muted">Loading scans...</p>}
        {!loadingList && scans.length === 0 && (
          <p className="muted">No scans stored yet. Enqueue a job from the Jobs tab.</p>
        )}
        <div className="scan-list">
          {scans.map((scan) => (
            <button
              key={scan.scan_id}
              type="button"
              className={`scan-item ${selectedScanId === scan.scan_id ? "active" : ""}`}
              onClick={() => setSelectedScanId(scan.scan_id)}
            >
              <div className="scan-item-url">{scan.target_base_url}</div>
              <div className="meta-row">
                <span className="badge badge-muted">{scan.safety_profile}</span>
                <span>{scan.finding_count} findings</span>
              </div>
            </button>
          ))}
        </div>
      </aside>

      <section className="card">
        {error && <div className="error-banner">{error}</div>}
        {loadingScan && <p className="muted">Loading scan details...</p>}
        {!loadingScan && !selectedScan && (
          <p className="muted">Select a scan from the left pane to inspect findings and triage.</p>
        )}
        {!loadingScan && selectedScan && (
          <>
            <div className="row-between">
              <div>
                <h2 style={{ margin: 0, fontSize: 18 }}>{selectedScan.target_base_url}</h2>
                <div className="meta-row">
                  <span className="mono">{selectedScan.scan_id}</span>
                  <span className="badge badge-muted">{selectedScan.safety_profile}</span>
                  <span>{selectedScan.operations_scanned} ops scanned</span>
                </div>
              </div>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <a
                  className="btn btn-sm"
                  href={api.getReportUrl(selectedScan.scan_id, "html")}
                  download
                >
                  HTML Report
                </a>
                <a
                  className="btn btn-sm"
                  href={api.getReportUrl(selectedScan.scan_id, "csv")}
                  download
                >
                  CSV Export
                </a>
                <a
                  className="btn btn-sm"
                  href={api.getReportUrl(selectedScan.scan_id, "sarif")}
                  target="_blank"
                  rel="noreferrer"
                >
                  SARIF JSON
                </a>
                {canDelete && (
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    onClick={() => void handleDeleteScan(selectedScan.scan_id)}
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>

            <div className="summary-grid">
              {SEVERITY_ORDER.map((sev) => (
                <div key={sev} className="sev-box">
                  <strong>{severityCounts[sev]}</strong>
                  <span className="muted" style={{ fontSize: 11, textTransform: "uppercase" }}>
                    {sev}
                  </span>
                </div>
              ))}
            </div>

            <div className="disclaimer">{COMPLIANCE_DISCLAIMER}</div>

            <div className="filter-bar">
              <select
                className="select"
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | "all")}
              >
                <option value="all">All Severities</option>
                {SEVERITY_ORDER.map((sev) => (
                  <option key={sev} value={sev}>
                    {sev.toUpperCase()}
                  </option>
                ))}
              </select>

              <select
                className="select"
                aria-label="Filter by triage state"
                value={triageFilter}
                onChange={(e) => setTriageFilter(e.target.value as TriageState | "all")}
              >
                <option value="all">All Triage States</option>
                {TRIAGE_STATES.map((state) => (
                  <option key={state} value={state}>
                    {state}
                  </option>
                ))}
              </select>

              <input
                className="input"
                type="search"
                style={{ flex: "1 1 220px" }}
                placeholder="Search rule, endpoint, CWE..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>

            {filteredFindings.length === 0 ? (
              <p className="muted">No findings match the current filters.</p>
            ) : (
              filteredFindings.map((finding) => {
                const isExpanded = expandedFingerprint === finding.fingerprint;
                const draftState = triageDrafts[finding.fingerprint] ?? finding.triage_state;
                const draftReason = reasonDrafts[finding.fingerprint] ?? "";

                return (
                  <div
                    key={finding.fingerprint}
                    className={`finding-card sev-${finding.severity}`}
                  >
                    <button
                      type="button"
                      className="finding-summary"
                      onClick={() =>
                        setExpandedFingerprint(isExpanded ? null : finding.fingerprint)
                      }
                      aria-expanded={isExpanded}
                    >
                      <span className={`badge badge-${finding.severity}`}>
                        {finding.severity}
                      </span>
                      <span className="badge badge-muted">{finding.confidence}</span>
                      <span className="badge badge-muted">{finding.triage_state}</span>
                      <span style={{ fontWeight: 600 }}>{finding.title}</span>
                      <span className="mono muted" style={{ marginLeft: "auto", fontSize: 12 }}>
                        {finding.method} {finding.endpoint}
                      </span>
                    </button>

                    {isExpanded && (
                      <div className="finding-body">
                        <div style={{ marginBottom: 8 }}>
                          <span className="chip">Rule: {finding.rule_id}</span>
                          <span className="chip">CWE: {finding.cwe_id}</span>
                          <span className="chip">Fingerprint: {finding.fingerprint}</span>
                          {finding.cvss_score !== null && (
                            <span className="chip">
                              CVSS: {finding.cvss_score.toFixed(1)}
                              {finding.cvss_vector ? ` (${finding.cvss_vector})` : ""}
                            </span>
                          )}
                        </div>

                        <p style={{ marginTop: 4 }}>{finding.description}</p>

                        <div className="muted" style={{ fontSize: 11, textTransform: "uppercase" }}>
                          Evidence Summary
                        </div>
                        <pre className="code-block">{finding.evidence.summary}</pre>

                        {finding.evidence.transactions.length > 0 && (
                          <>
                            <div
                              className="muted"
                              style={{ fontSize: 11, textTransform: "uppercase" }}
                            >
                              HTTP Transactions
                            </div>
                            {finding.evidence.transactions.map((tx, idx) => (
                              <div key={`${finding.fingerprint}-tx-${idx}`}>
                                <div className="meta-row">
                                  <span className="mono">
                                    #{idx + 1} {tx.method} {tx.url} — HTTP {tx.status_code} (
                                    {tx.elapsed_ms.toFixed(1)} ms)
                                  </span>
                                </div>
                                {tx.response_body_preview && (
                                  <pre className="code-block">{tx.response_body_preview}</pre>
                                )}
                              </div>
                            ))}
                          </>
                        )}

                        <div className="muted" style={{ fontSize: 11, textTransform: "uppercase" }}>
                          Remediation
                        </div>
                        <p style={{ marginTop: 4 }}>{finding.remediation}</p>

                        {finding.control_references.length > 0 && (
                          <div>
                            <div
                              className="muted"
                              style={{ fontSize: 11, textTransform: "uppercase" }}
                            >
                              Control Reference Mapping
                            </div>
                            <div style={{ marginTop: 4 }}>
                              {finding.control_references.map((ref) => (
                                <span
                                  key={`${ref.framework}-${ref.control_id}`}
                                  className="chip"
                                >
                                  {ref.framework}: {ref.control_id} — {ref.title}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}

                        <div className="triage-panel">
                          <label
                            htmlFor={`triage-${finding.fingerprint}`}
                            className="muted"
                            style={{ fontSize: 12 }}
                          >
                            Triage:
                          </label>
                          <select
                            id={`triage-${finding.fingerprint}`}
                            className="select"
                            disabled={!canTriage}
                            value={draftState}
                            onChange={(e) =>
                              setTriageDrafts((prev) => ({
                                ...prev,
                                [finding.fingerprint]: e.target.value as TriageState,
                              }))
                            }
                          >
                            {TRIAGE_STATES.map((state) => (
                              <option key={state} value={state}>
                                {state}
                              </option>
                            ))}
                          </select>
                          <input
                            className="input"
                            style={{ flex: "1 1 200px" }}
                            disabled={!canTriage}
                            placeholder={
                              canTriage
                                ? "Optional triage reason..."
                                : "Analyst role required to update triage"
                            }
                            value={draftReason}
                            onChange={(e) =>
                              setReasonDrafts((prev) => ({
                                ...prev,
                                [finding.fingerprint]: e.target.value,
                              }))
                            }
                          />
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={!canTriage || savingFingerprint === finding.fingerprint}
                            onClick={() => void handleSaveTriage(finding)}
                          >
                            {savingFingerprint === finding.fingerprint
                              ? "Saving..."
                              : "Save Triage"}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </>
        )}
      </section>
    </div>
  );
}
