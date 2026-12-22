import { useState, type FormEvent } from "react";
import { describeError, verifyToken, type ApiConfig } from "../api";

interface TokenGateProps {
  defaultBaseUrl: string;
  onSignIn: (config: ApiConfig) => void;
}

export const TokenGate = ({ defaultBaseUrl, onSignIn }: TokenGateProps) => {
  const [baseUrl, setBaseUrl] = useState(defaultBaseUrl);
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const config = { baseUrl: baseUrl.trim().replace(/\/+$/, ""), token: token.trim() };
    if (!config.token) {
      setError("Enter an API token.");
      return;
    }
    setPending(true);
    setError(null);
    try {
      await verifyToken(config);
      onSignIn(config);
    } catch (caught) {
      setError(describeError(caught));
    } finally {
      setPending(false);
    }
  };

  return (
    <div className="auth-page">
      <form className="auth-card" onSubmit={submit}>
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            O
          </span>
          <div>
            <h1>ordonnanz</h1>
            <p className="brand-sub">Server panel</p>
          </div>
        </div>

        <p className="auth-hint">
          Sign in with a bearer token created by <code>ordonnanz-server token create</code>.
          The panel keeps it in this tab's session storage only.
        </p>

        <div className="field">
          <label htmlFor="server-url">Server URL</label>
          <input
            id="server-url"
            name="serverUrl"
            type="url"
            value={baseUrl}
            onChange={(event) => setBaseUrl(event.target.value)}
            placeholder="http://127.0.0.1:8787"
            required
          />
        </div>

        <div className="field">
          <label htmlFor="token">API token</label>
          <input
            id="token"
            name="token"
            type="password"
            autoComplete="off"
            spellCheck={false}
            value={token}
            onChange={(event) => setToken(event.target.value)}
            placeholder="Paste the token secret"
            required
          />
          <span className="field-hint">Needs the `read` scope; `write` adds create and delete.</span>
        </div>

        {error && (
          <div className="banner-error" role="alert">
            {error}
          </div>
        )}

        <button type="submit" className="button primary" disabled={pending}>
          {pending ? "Checking…" : "Sign in"}
        </button>
      </form>
    </div>
  );
};