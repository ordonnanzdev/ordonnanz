import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { RecoveryFinding } from "../bridge/types";
import { DesktopLayoutProvider } from "../desktopLayout";
import {
  RecoverySessionDialog,
  type RecoverySessionState,
} from "./RecoverySessionDialog";

const baseSession = (patch: Partial<RecoverySessionState> = {}): RecoverySessionState => ({
  open: true,
  stage: "reconnecting",
  statusText: "Reconnecting work",
  detail: "Starting the connection and checking its safeguards.",
  logs: [
    { id: 1, at: 1_700_000_000_000, tone: "info", message: "Emergency recovery requested." },
    { id: 2, at: 1_700_000_001_000, tone: "success", message: "Session stopped and helper state reconciled." },
  ],
  report: null,
  finding: null,
  platform: "windows",
  busy: false,
  error: "",
  ...patch,
});

const finding = (): RecoveryFinding => ({
  scenario: "windows-port53-conflict",
  severity: "warning",
  evidence: "A process or service is using the Windows DNS port 53 endpoint.",
  owner: {
    transport: "tcp",
    address: "127.0.0.1:53",
    pid: 4676,
    process_name: "dnscrypt-proxy.exe",
    service_name: "dnscrypt-proxy",
    app_label: "DNSCrypt proxy",
  },
  risk: "needs_confirmation",
  action: "stop-service-and-restore",
  confirmation_token: "token-1",
});

const renderDialog = (
  session: RecoverySessionState,
  showLogs: boolean,
) =>
  renderToStaticMarkup(
    <DesktopLayoutProvider>
      <RecoverySessionDialog
        session={session}
        showLogs={showLogs}
        onConfirm={() => undefined}
        onCancelConfirmation={() => undefined}
        onClose={() => undefined}
      />
    </DesktopLayoutProvider>,
  );

describe("recovery session dialog", () => {
  it("shows plain status and what is happening for basic users without raw logs", () => {
    const html = renderDialog(baseSession(), false);
    expect(html).toContain('role="dialog"');
    expect(html).toContain("Emergency recovery");
    expect(html).toContain("Reconnecting work");
    expect(html).toContain("Starting the connection and checking its safeguards.");
    expect(html).toContain("Recovery details are recorded in Logs &amp; events.");
    expect(html).not.toContain("Recovery log");
    expect(html).not.toContain("Emergency recovery requested.");
  });

  it("shows the detailed recovery log for advanced users", () => {
    const html = renderDialog(baseSession(), true);
    expect(html).toContain("Recovery log");
    expect(html).toContain("Also recorded in Logs &amp; events");
    expect(html).toContain('role="log"');
    expect(html).toContain("Emergency recovery requested.");
    expect(html).toContain("Session stopped and helper state reconciled.");
    expect(html).toContain("SUCCESS");
  });

  it("keeps the required confirmation inside the same recovery dialog", () => {
    const html = renderDialog(baseSession({
      stage: "confirming",
      statusText: "Your confirmation is needed",
      detail: "DNSCrypt proxy is holding 127.0.0.1:53.",
      finding: finding(),
    }), false);
    expect(html.match(/role="dialog"/g)?.length).toBe(1);
    expect(html).toContain("Recovery needs your confirmation");
    expect(html).toContain("Confirmation required");
    expect(html).toContain("DNSCrypt proxy");
    expect(html).toContain("dnscrypt-proxy");
    expect(html).toContain("PID 4676");
    expect(html).toContain("Cancel recovery");
    expect(html).toContain("Stop service and continue");
    expect(html).toContain("After you disconnect");
  });

  it("shows the completed state and where the logs are recorded", () => {
    const html = renderDialog(baseSession({
      stage: "complete",
      statusText: "Recovery complete",
      detail: "work is connected. Recovery logs are recorded in Logs & events.",
    }), false);
    expect(html).toContain("Recovery complete");
    expect(html).toContain("work is connected. Recovery logs are recorded in Logs &amp; events.");
    expect(html).not.toContain("Cancel recovery");
    expect(html).not.toContain("Close</span>");
  });

  it("keeps failures visible with an error banner and a Close action", () => {
    const html = renderDialog(baseSession({
      stage: "failed",
      statusText: "Recovery could not reconnect",
      detail: "The connection is still failing.",
      error: "The connection is still failing.",
    }), false);
    expect(html).toContain("Recovery needs attention");
    expect(html).toContain('role="alert"');
    expect(html).toContain("The connection is still failing.");
    expect(html).toContain("Close");
  });
});
