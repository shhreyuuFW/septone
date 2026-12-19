import type {
  ApiKeyResponse,
  AuthSessionResponse,
  CreatedApiKeyResponse,
  CreateJobRequest,
  HealthResponse,
  JobResponse,
  PlatformRole,
  ScanResult,
  ScanSummary,
  TriageResponse,
  UpdateTriageRequest,
  UserResponse,
} from "../types/api";

const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export class ApiError extends Error {
  public readonly status: number;
  public readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export interface JobEventSubscription {
  close: () => void;
}

export class SeptoneApiClient {
  private csrfToken: string | null = null;
  private readonly baseUrl: string;

  constructor(baseUrl = "") {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  public setCsrfToken(token: string | null): void {
    this.csrfToken = token && token.length > 0 ? token : null;
  }

  public getCsrfToken(): string | null {
    return this.csrfToken;
  }

  private async request<T>(
    path: string,
    options: {
      method?: string;
      body?: unknown;
    } = {},
  ): Promise<T> {
    const method = (options.method ?? "GET").toUpperCase();
    const headers: Record<string, string> = {};

    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (STATE_CHANGING_METHODS.has(method) && this.csrfToken !== null) {
      headers["X-CSRF-Token"] = this.csrfToken;
    }

    const response = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      credentials: "include",
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });

    if (!response.ok) {
      let detail = `Request failed with HTTP ${response.status}`;
      try {
        const errPayload = (await response.json()) as { detail?: unknown };
        if (typeof errPayload.detail === "string" && errPayload.detail.length > 0) {
          detail = errPayload.detail;
        }
      } catch {
        // Keep generic HTTP error message when response body is not JSON.
      }
      throw new ApiError(response.status, detail);
    }

    if (response.status === 204) {
      return undefined as T;
    }
    return (await response.json()) as T;
  }

  public health(): Promise<HealthResponse> {
    return this.request<HealthResponse>("/api/v1/health");
  }

  public bootstrap(email: string, password: string): Promise<UserResponse> {
    return this.request<UserResponse>("/api/v1/auth/bootstrap", {
      method: "POST",
      body: { email, password },
    });
  }

  public async login(email: string, password: string): Promise<AuthSessionResponse> {
    const session = await this.request<AuthSessionResponse>("/api/v1/auth/login", {
      method: "POST",
      body: { email, password },
    });
    this.setCsrfToken(session.csrf_token);
    return session;
  }

  public async logout(): Promise<void> {
    await this.request<void>("/api/v1/auth/logout", { method: "POST" });
    this.setCsrfToken(null);
  }

  public async getSession(): Promise<AuthSessionResponse> {
    const session = await this.request<AuthSessionResponse>("/api/v1/auth/session");
    this.setCsrfToken(session.csrf_token);
    return session;
  }

  public listScans(limit = 50, offset = 0): Promise<ScanSummary[]> {
    return this.request<ScanSummary[]>(
      `/api/v1/scans?limit=${encodeURIComponent(String(limit))}&offset=${encodeURIComponent(String(offset))}`,
    );
  }

  public getScan(scanId: string): Promise<ScanResult> {
    return this.request<ScanResult>(`/api/v1/scans/${encodeURIComponent(scanId)}`);
  }

  public deleteScan(scanId: string): Promise<void> {
    return this.request<void>(`/api/v1/scans/${encodeURIComponent(scanId)}`, {
      method: "DELETE",
    });
  }

  public updateTriage(
    fingerprint: string,
    payload: UpdateTriageRequest,
  ): Promise<TriageResponse> {
    return this.request<TriageResponse>(
      `/api/v1/triage/${encodeURIComponent(fingerprint)}`,
      {
        method: "PUT",
        body: payload,
      },
    );
  }

  public listJobs(limit = 50, offset = 0): Promise<JobResponse[]> {
    return this.request<JobResponse[]>(
      `/api/v1/jobs?limit=${encodeURIComponent(String(limit))}&offset=${encodeURIComponent(String(offset))}`,
    );
  }

  public createJob(payload: CreateJobRequest): Promise<JobResponse> {
    return this.request<JobResponse>("/api/v1/jobs", {
      method: "POST",
      body: payload,
    });
  }

  public cancelJob(jobId: string): Promise<JobResponse> {
    return this.request<JobResponse>(
      `/api/v1/jobs/${encodeURIComponent(jobId)}/cancel`,
      { method: "POST" },
    );
  }

  public subscribeJobEvents(
    jobId: string,
    onEvent: (event: Partial<JobResponse>) => void,
    onError?: () => void,
  ): JobEventSubscription {
    const url = `${this.baseUrl}/api/v1/jobs/${encodeURIComponent(jobId)}/events`;
    const source = new EventSource(url, { withCredentials: true });
    source.onmessage = (evt: MessageEvent<string>) => {
      try {
        const parsed = JSON.parse(evt.data) as Partial<JobResponse>;
        onEvent(parsed);
      } catch {
        // Ignore malformed keep-alive or partial SSE frames.
      }
    };
    source.onerror = () => {
      onError?.();
    };
    return {
      close: () => source.close(),
    };
  }

  public listApiKeys(): Promise<ApiKeyResponse[]> {
    return this.request<ApiKeyResponse[]>("/api/v1/auth/api-keys");
  }

  public createApiKey(
    name: string,
    role: PlatformRole,
  ): Promise<CreatedApiKeyResponse> {
    return this.request<CreatedApiKeyResponse>("/api/v1/auth/api-keys", {
      method: "POST",
      body: { name, role },
    });
  }

  public revokeApiKey(keyId: string): Promise<void> {
    return this.request<void>(`/api/v1/auth/api-keys/${encodeURIComponent(keyId)}`, {
      method: "DELETE",
    });
  }

  public getReportUrl(scanId: string, format: "html" | "csv" | "sarif"): string {
    const encoded = encodeURIComponent(scanId);
    if (format === "sarif") {
      return `${this.baseUrl}/api/v1/scans/${encoded}/sarif`;
    }
    return `${this.baseUrl}/api/v1/scans/${encoded}/report.${format}`;
  }
}

export const defaultApiClient = new SeptoneApiClient();
