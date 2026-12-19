import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { SeptoneApiClient } from "../api/client";
import type {
  AuthSessionResponse,
  JobResponse,
  ScanResult,
  ScanSummary,
  TriageResponse,
} from "../types/api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const mockSession: AuthSessionResponse = {
  user: {
    id: "user-1",
    email: "analyst@example.test",
    role: "analyst",
    is_active: true,
    created_at: "2026-12-19T00:00:00Z",
  },
  csrf_token: "csrf-test-token-123",
};

const mockScans: ScanSummary[] = [
  {
    scan_id: "scan-abc-123",
    target_base_url: "https://api.example.test",
    safety_profile: "passive",
    started_at: "2026-12-19T00:00:00Z",
    completed_at: "2026-12-19T00:01:00Z",
    operations_scanned: 4,
    finding_count: 1,
  },
];

const mockScanDetail: ScanResult = {
  scan_id: "scan-abc-123",
  target_base_url: "https://api.example.test",
  safety_profile: "passive",
  started_at: "2026-12-19T00:00:00Z",
  completed_at: "2026-12-19T00:01:00Z",
  operations_scanned: 4,
  errors: [],
  findings: [
    {
      rule_id: "SPT-HDR-HSTS",
      title: "Missing Strict-Transport-Security Header",
      description: "Responses do not include HSTS.",
      severity: "medium",
      confidence: "CONFIRMED",
      operation_id: "get_health",
      endpoint: "/api/health",
      method: "GET",
      protocol: "rest",
      evidence: {
        summary: "HSTS header absent on HTTP 200 response.",
        transactions: [],
        details: {},
      },
      remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
      cwe_id: "CWE-319",
      control_references: [
        {
          framework: "OWASP API Top 10 (2023)",
          control_id: "API8:2023",
          title: "Security Misconfiguration",
        },
      ],
      cvss_vector: null,
      cvss_score: 5.3,
      triage_state: "OPEN",
      fingerprint: "fp-hsts-001",
      detected_at: "2026-12-19T00:00:30Z",
    },
  ],
};

class MockEventSource {
  public onmessage: ((evt: MessageEvent<string>) => void) | null = null;
  public onerror: (() => void) | null = null;
  public close(): void {}
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Septone Triage Console", () => {
  it("logs in, displays findings & report links, and saves triage with X-CSRF-Token", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();

      if (url.endsWith("/api/v1/auth/session")) {
        return jsonResponse({ detail: "Not authenticated." }, 401);
      }
      if (url.endsWith("/api/v1/auth/login") && method === "POST") {
        return jsonResponse(mockSession);
      }
      if (url.includes("/api/v1/scans?") && method === "GET") {
        return jsonResponse(mockScans);
      }
      if (url.endsWith("/api/v1/scans/scan-abc-123") && method === "GET") {
        return jsonResponse(mockScanDetail);
      }
      if (url.endsWith("/api/v1/triage/fp-hsts-001") && method === "PUT") {
        const headers = (init?.headers ?? {}) as Record<string, string>;
        expect(headers["X-CSRF-Token"]).toBe("csrf-test-token-123");
        const updated: TriageResponse = {
          fingerprint: "fp-hsts-001",
          triage_state: "CONFIRMED",
          reason: "Verified in staging",
          updated_by: "analyst@example.test",
          updated_at: "2026-12-19T00:02:00Z",
        };
        return jsonResponse(updated);
      }
      return jsonResponse({ detail: `Unexpected mock call: ${method} ${url}` }, 404);
    });

    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("EventSource", MockEventSource);

    const user = userEvent.setup();
    render(<App api={new SeptoneApiClient()} />);

    // Unauthenticated view renders Sign In form.
    await screen.findByLabelText("Email");
    await user.type(screen.getByLabelText("Email"), "analyst@example.test");
    await user.type(screen.getByLabelText("Password"), "StrongPassword!123");
    await user.click(screen.getAllByRole("button", { name: "Sign In" })[1]);

    // Scan detail & honest disclaimer render.
    await screen.findByText("Missing Strict-Transport-Security Header");
    expect(
      screen.getByText(/do not constitute automated regulatory certification/i),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "HTML Report" })).toHaveAttribute(
      "href",
      "/api/v1/scans/scan-abc-123/report.html",
    );
    expect(screen.getByRole("link", { name: "CSV Export" })).toHaveAttribute(
      "href",
      "/api/v1/scans/scan-abc-123/report.csv",
    );
    expect(screen.getByRole("link", { name: "SARIF JSON" })).toHaveAttribute(
      "href",
      "/api/v1/scans/scan-abc-123/sarif",
    );

    // Expand finding and update triage state.
    await user.click(screen.getByRole("button", { name: /Missing Strict-Transport-Security/i }));
    await user.selectOptions(screen.getByLabelText("Triage:"), "CONFIRMED");
    await user.type(screen.getByPlaceholderText("Optional triage reason..."), "Verified in staging");
    await user.click(screen.getByRole("button", { name: "Save Triage" }));

    await waitFor(() => {
      const triageCalls = fetchMock.mock.calls.filter(([url]) =>
        String(url).includes("/api/v1/triage/fp-hsts-001"),
      );
      expect(triageCalls.length).toBe(1);
    });
  });

  it("enqueues a lint_graphql job from the Jobs tab with X-CSRF-Token", async () => {
    const createdJob: JobResponse = {
      job_id: "job-gql-001",
      status: "queued",
      job_kind: "lint_graphql",
      target_base_url: "https://offline.spec.local",
      safety_profile: "safe-active",
      scan_id: null,
      cancel_requested: false,
      progress_completed: 0,
      progress_total: 0,
      findings_count: 0,
      error_message: null,
      created_at: "2026-12-19T00:00:00Z",
      started_at: null,
      completed_at: null,
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();

      if (url.endsWith("/api/v1/auth/session")) return jsonResponse(mockSession);
      if (url.includes("/api/v1/scans?")) return jsonResponse([]);
      if (url.includes("/api/v1/jobs?") && method === "GET") return jsonResponse([]);
      if (url.endsWith("/api/v1/jobs") && method === "POST") {
        const headers = (init?.headers ?? {}) as Record<string, string>;
        expect(headers["X-CSRF-Token"]).toBe("csrf-test-token-123");
        return jsonResponse(createdJob, 202);
      }
      return jsonResponse({ detail: `Unexpected mock call: ${method} ${url}` }, 404);
    });

    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("EventSource", MockEventSource);

    const user = userEvent.setup();
    render(<App api={new SeptoneApiClient()} />);

    await screen.findByRole("button", { name: "Jobs & Live SSE" });
    await user.click(screen.getByRole("button", { name: "Jobs & Live SSE" }));

    await screen.findByLabelText("GraphQL SDL");
    await user.type(screen.getByLabelText("GraphQL SDL"), "type Query {{ ping: String }}");
    await user.click(screen.getByRole("button", { name: "Enqueue Job" }));

    await screen.findByText("job-gql-00");
  });
});
