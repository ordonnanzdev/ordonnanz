import { useEffect, useState } from "react";
import logo from "../assets/ordonnanz-logo-icon.png";
import { networkApi, recoveryApi, statusApi } from "../daemonApi";
import type {
  EventEntry,
  LogEntry,
  PreflightReport,
  RecoveryReport,
  StatusResponse,
} from "../bridge/types";
import {
  RECOVERY_REVIEW_EVENT,
  describeRecoveryFinding,
} from "../components/RecoveryConfirmDialog";
import { DialogPresence, Badge, Button, ErrorBanner, Panel, StatusBadge } from "../components/ui";

import { DiagnosticsExportDialog } from "./DiagnosticsExportDialog";
import { desktopBuild, desktopVersion } from "../buildInfo";
import { useDesktopLayout } from "../desktopLayout";

const bridgeHelp = "The desktop host uses a least-privilege bridge to the local ordonnanzd control socket. The webview has no shell, filesystem, network or process access.";

export interface ConnectionFinding {
  severity: "ok" | "info" | "warn" | "error";
  title: string;
  detail: string;
}

const connectionHaystack = (
  status: StatusResponse | null,
  logs: LogEntry[],
  events: EventEntry[],
): string => {
  const parts: string[] = [];
  const activeSince = status?.state === "active" ? status.since : null;
  const isCurrent = (at: number) => activeSince == null || at > activeSince;
  if (status?.state !== "active" && status?.last_exit_reason) parts.push(status.last_exit_reason);
  for (const entry of logs.slice(-30)) {
    if (isCurrent(entry.at) && (entry.level === "warn" || entry.level === "error")) parts.push(entry.message);
  }
  for (const event of events.slice(-30)) {
    if (isCurrent(event.at) && (
      event.kind === "reconnect" || event.kind === "reconnect_waiting" ||
      event.kind === "reconnect_failed" ||
      event.kind === "reconnected" ||
      event.kind === "network_change" ||
      event.kind === "network_offline" ||
      event.kind === "network_restored" ||
      event.kind === "up_failed"
    )) {
      parts.push(`${event.kind} ${event.detail}`);
    }
  }
  return parts.map((part) => part.split(" — ", 1)[0]).join(" ").toLowerCase();
};

export const diagnoseConnection = (
  status: StatusResponse | null,
  logs: LogEntry[],
  events: EventEntry[],
): ConnectionFinding[] => {
  if (!status) return [];
  const findings: ConnectionFinding[] = [];
  if (status.state === "active") {
    findings.push({
      severity: "ok",
      title: "Tunnel is active",
      detail:
        "The TUN data path is running and the system route monitor is watching for network changes.",
    });
  } else if (status.state === "starting") {
    findings.push({
      severity: "info",
      title: "Connecting or reconnecting",
      detail:
        "The daemon is building the tunnel, routes, firewall and DNS state.",
    });
  } else if (status.state === "error" && status.reconnect_pending) {
    findings.push({
      severity: "info",
      title: "Automatic reconnect is waiting",
      detail: status.last_exit_reason ?? "The daemon will retry when the network is available.",
    });
  } else if (status.state === "error") {
    findings.push({
      severity: "error",
      title: "Connection failed",
      detail: status.last_exit_reason ?? "No failure reason was recorded.",
    });
  }
  const haystack = connectionHaystack(status, logs, events);
  if (haystack.includes("network changed") || haystack.includes("network_change")) {
    findings.push({
      severity: "warn",
      title: "Network change detected",
      detail:
        "The default route changed. ordonnanz tears down the old path and reconnects automatically when the new path is ready.",
    });
  }
  if (haystack.includes("network offline") || haystack.includes("no default route")) {
    findings.push({
      severity: "warn",
      title: "No default network route",
      detail:
        "Wi-Fi or Ethernet appears offline. Reconnection resumes automatically when a default route returns.",
    });
  }
  if (
    haystack.includes("permission denied") ||
    haystack.includes("authorize") ||
    haystack.includes("eauth")
  ) {
    findings.push({
      severity: "error",
      title: "Privileged helper authorization required",
      detail:
        "Open Permissions and approve the privileged helper authorization prompt, then reconnect.",
    });
  }
  if (
    haystack.includes("cannot connect to helper") ||
    haystack.includes("helper is not running") ||
    haystack.includes("helper refused")
  ) {
    findings.push({
      severity: "error",
      title: "Privileged helper unavailable",
      detail:
        "Reconnect from the desktop app so it can start or update the privileged helper. Reinstalling the app restores a missing helper binary.",
    });
  }
  if (haystack.includes("cannot resolve")) {
    findings.push({
      severity: "error",
      title: "Server name could not be resolved",
      detail:
        "Check internet/DNS connectivity and the profile server address. A stale DNS cache can be cleared from Diagnostics or Settings.",
    });
  }
  if (haystack.includes("reconnect_waiting") || haystack.includes("waiting for the vpn server on the restored network")) {
    findings.push({
      severity: "info",
      title: "Waiting for the VPN server",
      detail: "The default route is back. Automatic reconnect will continue when the VPN server answers on this network.",
    });
  }
  if (haystack.includes("tunnel dns check failed")) {
    findings.push({
      severity: "warn",
      title: "Tunnel DNS check did not get an answer",
      detail: "The resolver did not return a usable reply during the connection attempt. Review Routing Core → DNS.",
    });
  }
  if (
    haystack.includes("vpn server connection timed out") ||
    /\bconnecting to \S+ timed out\b/.test(haystack) ||
    haystack.includes("connection refused")
  ) {
    findings.push({
      severity: "warn",
      title: "Server connection timed out",
      detail:
        "The VPN server did not answer in time. Check that it is reachable on the current network and retry or switch profiles.",
    });
  }
  if (
    haystack.includes("pfctl") ||
    haystack.includes("pf drop rule") ||
    haystack.includes("firewall setup failed") ||
    haystack.includes("firewall rules could not") ||
    haystack.includes("routes:") ||
    haystack.includes("route setup failed")
  ) {
    findings.push({
      severity: "warn",
      title: "Route or firewall setup failed",
      detail:
        "Another VPN or firewall rule may be interfering. Disconnect other VPNs and retry; ordonnanz restores its own routes and PF state on teardown.",
    });
  }
  if (
    haystack.includes("flow loop failed") ||
    haystack.includes("flow loop stopped")
  ) {
    findings.push({
      severity: "warn",
      title: "Tunnel data path stopped",
      detail:
        "The daemon detected the stopped flow loop and rebuilds the tunnel automatically.",
    });
  }
  if (findings.length === 0) {
    findings.push({
      severity: "ok",
      title: "No connection problem detected",
      detail: status.last_exit_reason
        ? `Last recorded state: ${status.last_exit_reason}`
        : "No recent connection errors or automatic reconnects were recorded.",
    });
  }
  return findings;
};

export const DiagnosticsScreen = () => {
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [events, setEvents] = useState<EventEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [recoveryReport, setRecoveryReport] = useState<RecoveryReport | null>(null);
  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [recoveryError, setRecoveryError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    const load = () => {
      Promise.all([
        statusApi.status(),
        networkApi.logs(),
        networkApi.events(),
      ])
        .then(([nextStatus, nextLogs, nextEvents]) => {
          if (!alive) return;
          setStatus(nextStatus);
          setLogs(nextLogs);
          setEvents(nextEvents);
          setError(null);
        })
        .catch(() => {
          if (alive) setError("The daemon did not answer the diagnostics request.");
        });
      recoveryApi
        .status()
        .then((response) => {
          if (alive) setRecoveryReport(response.report ?? null);
        })
        .catch(() => {
          if (alive) setRecoveryReport(null);
        });
    };
    load();
    const timer = setInterval(load, 3000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  const runRecoveryDiagnosis = () => {
    setRecoveryBusy(true);
    setRecoveryError(null);
    recoveryApi
      .diagnose()
      .then(setPreflight)
      .catch(() => setRecoveryError("Auto Recovery diagnosis did not answer."))
      .finally(() => setRecoveryBusy(false));
  };

  const build = desktopBuild();
  const findings = diagnoseConnection(status, logs, events);
  const recentConnectionEvents = events
    .filter((event) =>
      [
        "reconnect",
        "reconnect_waiting",
        "reconnect_failed",
        "reconnected",
        "network_change",
        "network_offline",
        "network_restored",
        "up_failed",
      ].includes(event.kind),
    )
    .slice(-8)
    .reverse();

  return (
    <div className="diagnostics-screen">
      <Panel
        title="Auto Recovery"
        shortcut="diagnostics.recovery"
        guidance="Latest automatic diagnosis and repair report, plus a read-only check for known connection problems."
        actions={
          <Button size="sm" loading={recoveryBusy} onClick={runRecoveryDiagnosis}>
            Run diagnosis
          </Button>
        }
      >
        {recoveryError && <ErrorBanner message={recoveryError} />}
        {recoveryReport ? (
          <div>
            <p className="ui-field__hint">
              Last result: <strong>{recoveryReport.outcome}</strong> — {recoveryReport.summary}
            </p>
            {(recoveryReport.findings ?? []).length > 0 && (
              <ul className="diagnostics-findings">
                {recoveryReport.findings.map((finding, index) => (
                  <li key={`${finding.scenario}-${index}`} className="diagnostics-finding">
                    <strong>{finding.scenario}</strong> · {finding.risk}
                    <div className="ui-field__hint">{finding.evidence}</div>
                  </li>
                ))}
              </ul>
            )}
            {(recoveryReport.pending_confirmations ?? []).map((finding, index) => {
              const description = describeRecoveryFinding(finding, recoveryReport.platform);
              return (
                <div key={`confirm-${finding.scenario}-${index}`} className="diagnostics-finding">
                  <strong>{description.kindLabel}: {description.ownerName}</strong>
                  <div className="ui-field__hint">{description.summary}</div>
                  {finding.confirmation_token && (
                    <Button
                      size="sm"
                      onClick={() => window.dispatchEvent(new Event(RECOVERY_REVIEW_EVENT))}
                    >
                      Review and confirm
                    </Button>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="ui-field__hint">No automatic recovery report yet.</p>
        )}
        {preflight && (
          <div>
            <p className="ui-field__hint">
              Read-only diagnosis for <strong>{preflight.mode}</strong>: {preflight.status}
            </p>
            {preflight.findings.map((finding, index) => {
              const description = describeRecoveryFinding(finding, preflight.platform);
              return (
                <div key={`preflight-${finding.scenario}-${index}`} className="diagnostics-finding">
                  <strong>{finding.owner ? `${description.kindLabel}: ${description.ownerName}` : finding.scenario}</strong> · {finding.risk}
                  <div className="ui-field__hint">
                    {finding.owner ? description.summary : finding.evidence}
                  </div>
                </div>
              );
            })}
            {(preflight.alternatives ?? []).length > 0 && (
              <p className="ui-field__hint">
                Supported alternatives: {(preflight.alternatives ?? []).join(", ")}
              </p>
            )}
          </div>
        )}
      </Panel>

      <Panel
        title="Connection diagnostics"
        shortcut="diagnostics.connection"
        guidance="Live fault detection and automatic reconnect evidence reported by the daemon."
        actions={status ? <StatusBadge status={status.state} /> : undefined}
      >
        {error && <ErrorBanner message={error} />}
        <ul className="diagnostics-findings">
          {findings.map((finding, index) => (
            <li
              key={`${finding.title}-${index}`}
              className={`diagnostics-finding diagnostics-finding--${finding.severity}`}
            >
              <div className="diagnostics-finding__heading">
                <strong>{finding.title}</strong>
                <Badge tone={finding.severity === "ok" ? "success"
                  : finding.severity === "warn" ? "warning" : finding.severity === "error" ? "danger" : "info"}>
                  {{ ok: "OK", info: "Info", warn: "Warning", error: "Error" }[finding.severity]}
                </Badge>
              </div>
              <p className="ui-field__hint">{finding.detail}</p>
            </li>
          ))}
        </ul>
        {status?.last_exit_reason && (
          <p className="ui-field__hint">
            Last exit/reconnect reason: {status.last_exit_reason}
          </p>
        )}
        {recentConnectionEvents.length > 0 && (
          <div>
            <p className="ui-field__hint">Recent network and reconnect events</p>
            <ul className="diagnostics-events">
              {recentConnectionEvents.map((event, index) => (
                <li key={`${event.at}-${event.kind}-${index}`}>
                  <span className="diagnostics-event-kind">{event.kind}</span>{" "}
                  {event.detail}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>
      <div className="diagnostics-bottom-grid">
      <Panel title="About ordonnanz" shortcut="diagnostics.about"
        guidance={bridgeHelp}>
        <div className="about-brand">
          <img className="about-brand__logo" src={logo} alt="ordonnanz logo" />
          <div>
            <p className="about-brand__name">ordonnanz</p>
            <p className="ui-field__hint">
              Desktop {desktopVersion}{build && <> · Build <bdi>{build}</bdi></>}
            </p>
          </div>
        </div>
      </Panel>
      <Panel title="Diagnostics and support" shortcut="diagnostics.support"
        guidance={compact ? "The report combines core, routing, events and connection details for troubleshooting."
          : "Review connection details and recent activity for troubleshooting."}
        actions={<Button onClick={() => setExportOpen(true)}>Export diagnostics report</Button>}>
        {!compact && <p>Combine Core &amp; app, Routing and Events with connection and network details in one report.</p>}
      </Panel>
      </div>
      <DialogPresence present={exportOpen}>
        {exportOpen && <DiagnosticsExportDialog onClose={() => setExportOpen(false)} />}
      </DialogPresence>
    </div>
  );
};
