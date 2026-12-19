import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  ApiError,
  type SeptoneApiClient,
  type JobEventSubscription,
} from "../api/client";
import {
  hasRole,
  type CreateJobRequest,
  type JobKind,
  type JobResponse,
  type PlatformRole,
  type SafetyProfile,
} from "../types/api";

interface JobsViewProps {
  api: SeptoneApiClient;
  userRole: PlatformRole;
  onOpenScan: (scanId: string) => void;
}

const ACTIVE_STATUSES = new Set(["queued", "running"]);

export function JobsView({ api, userRole, onOpenScan }: JobsViewProps) {
  const [jobs, setJobs] = useState<JobResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [jobKind, setJobKind] = useState<JobKind>("lint_graphql");
  const [targetUrl, setTargetUrl] = useState("");
  const [safetyProfile, setSafetyProfile] = useState<SafetyProfile>("safe-active");
  const [environment, setEnvironment] = useState("production");
  const [useBuiltinTemplates, setUseBuiltinTemplates] = useState(true);
  const [payloadText, setPayloadText] = useState("");

  const subscriptionsRef = useRef<Map<string, JobEventSubscription>>(new Map());
  const canSubmit = hasRole(userRole, "analyst");

  const loadJobs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await api.listJobs();
      setJobs(items);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load jobs.");
    } finally {
      setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void loadJobs();
  }, [loadJobs]);

  useEffect(() => {
    const subs = subscriptionsRef.current;
    return () => {
      for (const sub of subs.values()) {
        sub.close();
      }
      subs.clear();
    };
  }, []);

  function attachStream(jobId: string) {
    if (subscriptionsRef.current.has(jobId)) return;
    const sub = api.subscribeJobEvents(jobId, (evt) => {
      setJobs((prev) =>
        prev.map((j) => (j.job_id === jobId ? { ...j, ...evt } : j)),
      );
      if (evt.status && !ACTIVE_STATUSES.has(evt.status)) {
        sub.close();
        subscriptionsRef.current.delete(jobId);
      }
    });
    subscriptionsRef.current.set(jobId, sub);
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);

    const request: CreateJobRequest = {
      job_kind: jobKind,
      safety_profile: safetyProfile,
      environment,
      use_builtin_templates: useBuiltinTemplates,
    };

    try {
      if (jobKind === "lint_graphql") {
        request.graphql_sdl = payloadText;
      } else if (jobKind === "lint_openapi") {
        request.openapi_spec = JSON.parse(payloadText) as Record<string, unknown>;
      } else if (jobKind === "lint_oidc") {
        request.oidc_config = JSON.parse(payloadText) as Record<string, unknown>;
      } else {
        request.target_base_url = targetUrl.trim();
        request.openapi_spec = JSON.parse(payloadText) as Record<string, unknown>;
      }
    } catch {
      setError("Invalid JSON payload. Please provide valid JSON for the selected job type.");
      return;
    }

    setSubmitting(true);
    try {
      const created = await api.createJob(request);
      setJobs((prev) => [created, ...prev]);
      attachStream(created.job_id);
      setPayloadText("");
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to enqueue job.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCancel(jobId: string) {
    setError(null);
    try {
      const updated = await api.cancelJob(jobId);
      setJobs((prev) => prev.map((j) => (j.job_id === jobId ? updated : j)));
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to cancel job.");
    }
  }

  function statusBadgeClass(status: string): string {
    if (status === "completed") return "badge badge-ok";
    if (status === "failed") return "badge badge-critical";
    if (status === "running") return "badge badge-medium";
    return "badge badge-muted";
  }

  return (
    <div style={{ display: "grid", gap: 16 }}>
      {canSubmit && (
        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: 16 }}>Enqueue Scan or Lint Job</h2>
          {error && <div className="error-banner">{error}</div>}
          <form onSubmit={handleSubmit}>
            <div className="filter-bar" style={{ marginTop: 0 }}>
              <select
                className="select"
                aria-label="Job type"
                value={jobKind}
                onChange={(e) => setJobKind(e.target.value as JobKind)}
              >
                <option value="lint_graphql">Lint GraphQL SDL</option>
                <option value="lint_openapi">Lint OpenAPI JSON</option>
                <option value="lint_oidc">Lint OIDC Discovery JSON</option>
                <option value="scan">Active Scan (OpenAPI JSON)</option>
              </select>

              {jobKind === "lint_graphql" && (
                <input
                  className="input"
                  placeholder="Environment (e.g. production)"
                  value={environment}
                  onChange={(e) => setEnvironment(e.target.value)}
                />
              )}

              {jobKind === "scan" && (
                <>
                  <input
                    className="input"
                    required
                    style={{ flex: "1 1 240px" }}
                    placeholder="Target base URL (e.g. https://api.example.com)"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                  />
                  <select
                    className="select"
                    value={safetyProfile}
                    onChange={(e) => setSafetyProfile(e.target.value as SafetyProfile)}
                  >
                    <option value="passive">passive</option>
                    <option value="safe-active">safe-active</option>
                    <option value="aggressive">aggressive</option>
                  </select>
                  <label className="meta-row" style={{ marginTop: 0, cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={useBuiltinTemplates}
                      onChange={(e) => setUseBuiltinTemplates(e.target.checked)}
                    />
                    Built-in templates
                  </label>
                </>
              )}
            </div>

            <div className="form-group">
              <label htmlFor="job-payload">
                {jobKind === "lint_graphql" ? "GraphQL SDL" : "JSON Specification Payload"}
              </label>
              <textarea
                id="job-payload"
                className="textarea"
                required
                value={payloadText}
                onChange={(e) => setPayloadText(e.target.value)}
                placeholder={
                  jobKind === "lint_graphql"
                    ? "type Query { hello: String }"
                    : '{"openapi": "3.0.3", ...}'
                }
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Enqueuing..." : "Enqueue Job"}
            </button>
          </form>
        </section>
      )}

      <section className="card">
        <div className="row-between" style={{ marginBottom: 10 }}>
          <h2 style={{ margin: 0, fontSize: 16 }}>Jobs Queue</h2>
          <button type="button" className="btn btn-sm" onClick={() => void loadJobs()}>
            Refresh
          </button>
        </div>
        {!canSubmit && error && <div className="error-banner">{error}</div>}
        {loading ? (
          <p className="muted">Loading jobs...</p>
        ) : jobs.length === 0 ? (
          <p className="muted">No jobs recorded yet.</p>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Job ID</th>
                  <th>Kind</th>
                  <th>Status</th>
                  <th>Target</th>
                  <th>Progress</th>
                  <th>Findings</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.job_id}>
                    <td className="mono">{job.job_id.slice(0, 10)}</td>
                    <td>{job.job_kind}</td>
                    <td>
                      <span className={statusBadgeClass(job.status)}>{job.status}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {job.target_base_url}
                    </td>
                    <td>
                      {job.progress_completed} / {job.progress_total}
                    </td>
                    <td>{job.findings_count}</td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        {ACTIVE_STATUSES.has(job.status) && (
                          <>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => attachStream(job.job_id)}
                            >
                              Watch Live
                            </button>
                            {canSubmit && (
                              <button
                                type="button"
                                className="btn btn-danger btn-sm"
                                onClick={() => void handleCancel(job.job_id)}
                              >
                                Cancel
                              </button>
                            )}
                          </>
                        )}
                        {job.scan_id && (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => onOpenScan(job.scan_id ?? "")}
                          >
                            Open Scan
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
