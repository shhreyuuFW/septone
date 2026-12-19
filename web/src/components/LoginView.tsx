import { useState, type FormEvent } from "react";
import { ApiError, type SeptoneApiClient } from "../api/client";
import type { AuthSessionResponse } from "../types/api";

interface LoginViewProps {
  api: SeptoneApiClient;
  onAuthenticated: (session: AuthSessionResponse) => void;
}

export function LoginView({ api, onAuthenticated }: LoginViewProps) {
  const [mode, setMode] = useState<"login" | "bootstrap">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);

    try {
      if (mode === "bootstrap") {
        await api.bootstrap(email.trim(), password);
        setNotice("Admin account created. Signing you in...");
      }
      const session = await api.login(email.trim(), password);
      onAuthenticated(session);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail);
      } else {
        setError("Unable to reach the Septone control plane.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="login-wrapper">
      <div className="card login-card">
        <div className="brand" style={{ marginBottom: 12 }}>
          <span className="brand-title">Septone v3</span>
          <span className="brand-tag">Triage Console</span>
        </div>
        <p className="muted" style={{ marginTop: 0 }}>
          {mode === "login"
            ? "Sign in with your Septone Team Platform account."
            : "Bootstrap the initial administrator account (only allowed when 0 users exist)."}
        </p>

        <div className="nav-tabs" style={{ marginBottom: 14 }}>
          <button
            type="button"
            className={`tab-btn ${mode === "login" ? "active" : ""}`}
            onClick={() => {
              setMode("login");
              setError(null);
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            className={`tab-btn ${mode === "bootstrap" ? "active" : ""}`}
            onClick={() => {
              setMode("bootstrap");
              setError(null);
            }}
          >
            Initial Admin Bootstrap
          </button>
        </div>

        {error && <div className="error-banner">{error}</div>}
        {notice && <div className="info-banner">{notice}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="auth-email">Email</label>
            <input
              id="auth-email"
              className="input"
              type="email"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@example.com"
            />
          </div>
          <div className="form-group">
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              className="input"
              type="password"
              required
              minLength={mode === "bootstrap" ? 12 : 1}
              autoComplete={mode === "bootstrap" ? "new-password" : "current-password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={mode === "bootstrap" ? "Minimum 12 characters" : "Enter password"}
            />
          </div>
          <button
            type="submit"
            className="btn btn-primary"
            style={{ width: "100%", justifyContent: "center" }}
            disabled={submitting}
          >
            {submitting
              ? "Authenticating..."
              : mode === "login"
                ? "Sign In"
                : "Bootstrap & Sign In"}
          </button>
        </form>
      </div>
    </div>
  );
}
