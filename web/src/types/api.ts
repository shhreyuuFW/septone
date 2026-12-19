export type PlatformRole = "viewer" | "analyst" | "admin";

export type SafetyProfile = "passive" | "safe-active" | "aggressive";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Confidence = "CONFIRMED" | "FIRM" | "TENTATIVE";

export type TriageState =
  | "OPEN"
  | "CONFIRMED"
  | "FALSE_POSITIVE"
  | "ACCEPTED_RISK"
  | "FIXED";

export type JobStatus =
  | "queued"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

export type JobKind = "scan" | "lint_openapi" | "lint_graphql" | "lint_oidc";

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  deployment_mode: string;
}

export interface UserResponse {
  id: string;
  email: string;
  role: PlatformRole;
  is_active: boolean;
  created_at: string;
}

export interface AuthSessionResponse {
  user: UserResponse;
  csrf_token: string;
}

export interface ApiKeyResponse {
  id: string;
  name: string;
  key_prefix: string;
  role: PlatformRole;
  revoked: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface CreatedApiKeyResponse extends ApiKeyResponse {
  api_key: string;
}

export interface CreateJobRequest {
  job_kind: JobKind;
  target_base_url?: string | null;
  safety_profile?: SafetyProfile;
  openapi_spec?: Record<string, unknown> | null;
  graphql_sdl?: string | null;
  oidc_config?: Record<string, unknown> | null;
  environment?: string;
  use_builtin_templates?: boolean;
}

export interface JobResponse {
  job_id: string;
  status: JobStatus;
  job_kind: JobKind;
  target_base_url: string;
  safety_profile: SafetyProfile;
  scan_id: string | null;
  cancel_requested: boolean;
  progress_completed: number;
  progress_total: number;
  findings_count: number;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface ScanSummary {
  scan_id: string;
  target_base_url: string;
  safety_profile: SafetyProfile;
  started_at: string;
  completed_at: string;
  operations_scanned: number;
  finding_count: number;
}

export interface HttpTransaction {
  method: string;
  url: string;
  request_headers: Record<string, string>;
  request_body_preview: string;
  status_code: number;
  response_headers: Record<string, string>;
  response_body_preview: string;
  elapsed_ms: number;
}

export interface Evidence {
  summary: string;
  transactions: HttpTransaction[];
  details: Record<string, unknown>;
}

export interface ControlReference {
  framework: string;
  control_id: string;
  title: string;
}

export interface Finding {
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  operation_id: string;
  endpoint: string;
  method: string;
  protocol: string;
  evidence: Evidence;
  remediation: string;
  cwe_id: string;
  control_references: ControlReference[];
  cvss_vector: string | null;
  cvss_score: number | null;
  triage_state: TriageState;
  fingerprint: string;
  detected_at: string;
}

export interface ScanResult {
  scan_id: string;
  target_base_url: string;
  safety_profile: SafetyProfile;
  started_at: string;
  completed_at: string;
  operations_scanned: number;
  findings: Finding[];
  errors: string[];
}

export interface UpdateTriageRequest {
  triage_state: TriageState;
  reason?: string;
}

export interface TriageResponse {
  fingerprint: string;
  triage_state: TriageState;
  reason: string;
  updated_by: string;
  updated_at: string;
}

export const ROLE_RANK: Record<PlatformRole, number> = {
  viewer: 0,
  analyst: 1,
  admin: 2,
};

export const SEVERITY_ORDER: readonly Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

export const TRIAGE_STATES: readonly TriageState[] = [
  "OPEN",
  "CONFIRMED",
  "FALSE_POSITIVE",
  "ACCEPTED_RISK",
  "FIXED",
];

export function hasRole(role: PlatformRole, minRole: PlatformRole): boolean {
  return ROLE_RANK[role] >= ROLE_RANK[minRole];
}
