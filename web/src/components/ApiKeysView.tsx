import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, type SeptoneApiClient } from "../api/client";
import {
  ROLE_RANK,
  hasRole,
  type ApiKeyResponse,
  type PlatformRole,
} from "../types/api";

interface ApiKeysViewProps {
  api: SeptoneApiClient;
  userRole: PlatformRole;
}

const ALL_ROLES: readonly PlatformRole[] = ["viewer", "analyst", "admin"];

export function ApiKeysView({ api, userRole }: ApiKeysViewProps) {
  const [keys, setKeys] = useState<ApiKeyResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [role, setRole] = useState<PlatformRole>("analyst");
  const [createdSecret, setCreatedSecret] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const canManage = hasRole(userRole, "analyst");
  const allowedRoles = ALL_ROLES.filter((r) => ROLE_RANK[r] <= ROLE_RANK[userRole]);

  const loadKeys = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await api.listApiKeys();
      setKeys(items);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load API keys.");
    } finally {
      setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setCreatedSecret(null);
    setCopied(false);
    try {
      const created = await api.createApiKey(name.trim(), role);
      setCreatedSecret(created.api_key);
      setName("");
      await loadKeys();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to create API key.");
    }
  }

  async function handleRevoke(keyId: string) {
    setError(null);
    try {
      await api.revokeApiKey(keyId);
      await loadKeys();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to revoke API key.");
    }
  }

  async function handleCopySecret() {
    if (!createdSecret) return;
    try {
      await navigator.clipboard.writeText(createdSecret);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div style={{ display: "grid", gap: 16 }}>
      {canManage && (
        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: 16 }}>Mint CI API Key</h2>
          {error && <div className="error-banner">{error}</div>}
          {createdSecret && (
            <div className="secret-box">
              <div>
                <div style={{ fontSize: 12, fontWeight: 700 }}>
                  Save this key now — it will not be shown again:
                </div>
                <div className="mono">{createdSecret}</div>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => void handleCopySecret()}>
                {copied ? "Copied!" : "Copy"}
              </button>
            </div>
          )}
          <form onSubmit={handleCreate} className="filter-bar" style={{ margin: 0 }}>
            <input
              className="input"
              required
              style={{ flex: "1 1 220px" }}
              placeholder="Key label (e.g. github-actions-ci)"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <select
              className="select"
              value={role}
              onChange={(e) => setRole(e.target.value as PlatformRole)}
            >
              {allowedRoles.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button type="submit" className="btn btn-primary">
              Create API Key
            </button>
          </form>
        </section>
      )}

      <section className="card">
        <h2 style={{ marginTop: 0, fontSize: 16 }}>Existing CI API Keys</h2>
        {!canManage && error && <div className="error-banner">{error}</div>}
        {loading ? (
          <p className="muted">Loading keys...</p>
        ) : keys.length === 0 ? (
          <p className="muted">No API keys created yet.</p>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Prefix</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {keys.map((key) => (
                  <tr key={key.id}>
                    <td>{key.name}</td>
                    <td className="mono">{key.key_prefix}...</td>
                    <td>
                      <span className="badge badge-muted">{key.role}</span>
                    </td>
                    <td>
                      <span className={`badge ${key.revoked ? "badge-critical" : "badge-ok"}`}>
                        {key.revoked ? "revoked" : "active"}
                      </span>
                    </td>
                    <td>
                      {canManage && !key.revoked && (
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => void handleRevoke(key.id)}
                        >
                          Revoke
                        </button>
                      )}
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
