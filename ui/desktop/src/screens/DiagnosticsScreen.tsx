import { useEffect, useState } from "react";
import logo from "../assets/ordonnanz-logo-icon.png";
import { networkApi, statusApi } from "../daemonApi";
import type { EventEntry, LogEntry, StatusResponse } from "../bridge/types";
import { TruncatedText } from "../components/TruncatedText";
import { Badge, Button, ErrorBanner, Panel, StatusBadge } from "../components/ui";

import { DiagnosticsExportDialog } from "./DiagnosticsExportDialog";
import { desktopBuild, desktopVersion } from "../buildInfo";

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
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [events, setEvents] = useState<EventEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState(false);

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
    };
    load();
    const timer = setInterval(load, 3000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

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
        title="Connection diagnostics"
        shortcut="diagnostics.connection"
        description="Live fault detection and automatic reconnect evidence reported by the daemon."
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
              <p className="ui-field__hint">
                <TruncatedText text={finding.detail} maxChars={240} />
              </p>
            </li>
          ))}
        </ul>
        {status?.last_exit_reason && (
          <p className="ui-field__hint">
            Last exit/reconnect reason:{" "}
            <TruncatedText text={status.last_exit_reason} maxChars={200} />
          </p>
        )}
        {recentConnectionEvents.length > 0 && (
          <div>
            <p className="ui-field__hint">Recent network and reconnect events</p>
            <ul className="diagnostics-events">
              {recentConnectionEvents.map((event, index) => (
                <li key={`${event.at}-${event.kind}-${index}`}>
                  <span className="diagnostics-event-kind">{event.kind}</span>{" "}
                  <TruncatedText text={event.detail} maxChars={140} />
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>
      <Panel title="About ordonnanz" shortcut="diagnostics.about" description="Private client for the ordonnanz server core.">
        <div className="about-brand">
          <img className="about-brand__logo" src={logo} alt="ordonnanz logo" />
          <div>
            <p className="about-brand__name">ordonnanz</p>
            <p className="ui-field__hint">
              Desktop {desktopVersion}{build && <> · Build <bdi>{build}</bdi></>}
            </p>
          </div>
        </div>
        <p>
          <TruncatedText
            text="The desktop host uses a least-privilege bridge to the local ordonnanzd control socket. The webview has no shell, filesystem, network or process access."
            maxChars={140}
          />
        </p>
      </Panel>
      <Panel title="Diagnostics and support" shortcut="diagnostics.support"
        description="Review connection details and recent activity for troubleshooting."
        actions={<Button onClick={() => setExportOpen(true)}>Export diagnostics report</Button>}>
        <p>Combine Core &amp; app, Routing and Events with connection and network details in one report.</p>
      </Panel>
      {exportOpen && <DiagnosticsExportDialog onClose={() => setExportOpen(false)} />}
    </div>
  );
};
