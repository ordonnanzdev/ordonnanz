import { useCallback, useEffect, useState } from "react";
import { TokenGate } from "./components/TokenGate";
import { InboundsScreen } from "./screens/InboundsScreen";
import { ClientsScreen } from "./screens/ClientsScreen";
import { StatsScreen } from "./screens/StatsScreen";
import type { ApiConfig } from "./api";

type Tab = "inbounds" | "clients" | "stats";
type Theme = "light" | "dark";

const SESSION_KEY = "ordonnanz.panel.session";
const THEME_KEY = "ordonnanz.panel.theme";

const defaultBaseUrl = (): string =>
  (import.meta.env.VITE_API_BASE as string | undefined) ?? window.location.origin;

const loadSession = (): ApiConfig | null => {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) {
      return null;
    }
    const stored = JSON.parse(raw) as Partial<ApiConfig>;
    if (typeof stored.baseUrl === "string" && typeof stored.token === "string" && stored.token) {
      return { baseUrl: stored.baseUrl, token: stored.token };
    }
  } catch {
    // A malformed or unavailable session store just means signed out.
  }
  return null;
};

const initialTheme = (): Theme => {
  const stored = localStorage.getItem(THEME_KEY);
  if (stored === "light" || stored === "dark") {
    return stored;
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
};

const NAV: Array<{ id: Tab; label: string }> = [
  { id: "inbounds", label: "Inbounds" },
  { id: "clients", label: "Clients" },
  { id: "stats", label: "Stats" },
];

export const App = () => {
  const [session, setSession] = useState<ApiConfig | null>(loadSession);
  const [tab, setTab] = useState<Tab>("inbounds");
  const [theme, setTheme] = useState<Theme>(initialTheme);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  const signIn = useCallback((config: ApiConfig) => {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(config));
    setSession(config);
    setTab("inbounds");
  }, []);

  const signOut = useCallback(() => {
    sessionStorage.removeItem(SESSION_KEY);
    setSession(null);
  }, []);

  if (!session) {
    return <TokenGate defaultBaseUrl={defaultBaseUrl()} onSignIn={signIn} />;
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            O
          </span>
          <div>
            <p className="brand-name">ordonnanz</p>
            <p className="brand-sub">Server panel</p>
          </div>
        </div>

        <nav className="nav" aria-label="Sections">
          {NAV.map((item) => (
            <button
              key={item.id}
              type="button"
              className="nav-item"
              aria-current={tab === item.id ? "page" : undefined}
              onClick={() => setTab(item.id)}
            >
              <span className="nav-dot" aria-hidden="true" />
              {item.label}
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <p className="server-url" title={session.baseUrl}>
            {session.baseUrl}
          </p>
          <button
            type="button"
            className="button ghost"
            onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
          >
            {theme === "dark" ? "Use light theme" : "Use dark theme"}
          </button>
          <button type="button" className="button ghost" onClick={signOut}>
            Sign out
          </button>
        </div>
      </aside>

      <main className="content">
        {tab === "inbounds" && <InboundsScreen config={session} />}
        {tab === "clients" && <ClientsScreen config={session} />}
        {tab === "stats" && <StatsScreen config={session} />}
      </main>
    </div>
  );
};