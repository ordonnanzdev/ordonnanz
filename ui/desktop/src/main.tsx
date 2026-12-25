import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "../../tokens/dist/tokens.css";
import "./styles.css";
import "./components/ui.css";
import "./components/flow-canvas.css";
import "./components/shell.css";
import "./components/theme-runtime.css";
import "./components/rtl.css";
import "./components/share.css";
import "./screens/settings.css";
import "./screens/profiles.css";
import "./screens/editor.css";
import "./screens/subscriptions.css";
import "./screens/connection.css";
import "./screens/logs.css";
import "./screens/connections.css";
import "./screens/testing.css";
import "./screens/routing.css";
import "./screens/route-tester.css";
import "./screens/dns.css";
import "./screens/permissions.css";
import "./screens/onboarding.css";
import "./components/jsonc-editor.css";
import "./components/compact.css";
import { App } from "./App";
import { ThemeProvider } from "./theme";
import { I18nProvider } from "./i18n";
import { DesktopLayoutProvider } from "./desktopLayout";

const container = document.getElementById("root");
if (!container) {
  throw new Error("the desktop root element is missing");
}

createRoot(container).render(
  <StrictMode>
    <ThemeProvider persistKey="ordonnanz.desktop.theme">
      <I18nProvider>
        <DesktopLayoutProvider>
          <App />
        </DesktopLayoutProvider>
      </I18nProvider>
    </ThemeProvider>
  </StrictMode>,
);
