import { useCallback, useEffect, useState } from "react";
import { defaultApiClient, type SeptoneApiClient } from "./api/client";
import { ApiKeysView } from "./components/ApiKeysView";
import { JobsView } from "./components/JobsView";
import { LoginView } from "./components/LoginView";
import { ScansView } from "./components/ScansView";
import type { AuthSessionResponse, UserResponse } from "./types/api";

type ConsoleTab = "scans" | "jobs" | "keys";

interface AppProps {
  api?: SeptoneApiClient;
}

export function App({ api = defaultApiClient }: AppProps) {
  const [user, setUser] = useState<UserResponse | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [activeTab, setActiveTab] = useState<ConsoleTab>("scans");
  const [pendingScanId, setPendingScanId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void api
      .getSession()
      .then((session) => {
        if (!cancelled) {
          setUser(session.user);
        }
      })
      .catch(() => {
        if (!cancelled) {
          api.setCsrfToken(null);
          setUser(null);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setCheckingSession(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [api]);

  const handleAuthenticated = useCallback((session: AuthSessionResponse) => {
    setUser(session.user);
    setActiveTab("scans");
  }, []);

  const handleLogout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setPendingScanId(null);
    }
  }, [api]);

  const handleOpenScan = useCallback((scanId: string) => {
    setPendingScanId(scanId);
    setActiveTab("scans");
  }, []);

  const handleInitialScanConsumed = useCallback(() => {
    setPendingScanId(null);
  }, []);

  if (checkingSession) {
    return (
      <div className="login-wrapper">
        <p className="muted">Connecting to Septone control plane...</p>
      </div>
    );
  }

  if (user === null) {
    return <LoginView api={api} onAuthenticated={handleAuthenticated} />;
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-title">Septone v3</span>
          <span className="brand-tag">Triage Console</span>
        </div>

        <nav className="nav-tabs" aria-label="Console views">
          <button
            type="button"
            className={`tab-btn ${activeTab === "scans" ? "active" : ""}`}
            onClick={() => setActiveTab("scans")}
          >
            Scans &amp; Triage
          </button>
          <button
            type="button"
            className={`tab-btn ${activeTab === "jobs" ? "active" : ""}`}
            onClick={() => setActiveTab("jobs")}
          >
            Jobs &amp; Live SSE
          </button>
          <button
            type="button"
            className={`tab-btn ${activeTab === "keys" ? "active" : ""}`}
            onClick={() => setActiveTab("keys")}
          >
            CI API Keys
          </button>
        </nav>

        <div className="user-bar">
          <span className="muted">{user.email}</span>
          <span className="badge badge-muted">{user.role}</span>
          <button type="button" className="btn btn-sm" onClick={() => void handleLogout()}>
            Logout
          </button>
        </div>
      </header>

      <main className="main-content">
        {activeTab === "scans" && (
          <ScansView
            api={api}
            userRole={user.role}
            initialScanId={pendingScanId}
            onInitialScanConsumed={handleInitialScanConsumed}
          />
        )}
        {activeTab === "jobs" && (
          <JobsView api={api} userRole={user.role} onOpenScan={handleOpenScan} />
        )}
        {activeTab === "keys" && <ApiKeysView api={api} userRole={user.role} />}
      </main>
    </div>
  );
}
