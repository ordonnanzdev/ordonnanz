import { describe, expect, it } from "vitest";
import type { EventEntry, LogEntry, StatusResponse } from "../bridge/types";
import { diagnoseConnection } from "./DiagnosticsScreen";

const active: StatusResponse = {
  state: "active",
  profile: "work",
  since: 100,
  bytes_up: 0,
  bytes_down: 0,
  resolver: "captured-local",
  last_exit_reason: null,
  generation: 1,
};

describe("connection diagnostics", () => {
  it("reports a healthy active tunnel and network-change evidence", () => {
    const logs: LogEntry[] = [
      {
        at: 100,
        level: "warn",
        message: "connection interrupted: network changed: en0 via 192.168.1.1 -> en1 via 10.0.0.1; reconnecting automatically",
      },
      { at: 101, level: "info", message: "reconnected after network changed (attempt 1)" },
    ];
    const events: EventEntry[] = [
      { at: 100, kind: "reconnect", detail: "profile=work reason=network changed" },
      { at: 101, kind: "reconnected", detail: "profile=work attempts=1" },
    ];
    const findings = diagnoseConnection({ ...active, since: 99 }, logs, events);
    expect(findings.some((finding) => finding.title === "Tunnel is active")).toBe(true);
    expect(findings.some((finding) => finding.title === "Network change detected")).toBe(true);
  });

  it("keeps historical reconnect failures out of active findings", () => {
    const events: EventEntry[] = [
      { at: 98, kind: "reconnect_failed", detail: "VPN server connection timed out — check helper authorization, macOS route/DNS permissions and network connectivity" },
      { at: 99, kind: "reconnect_failed", detail: "Tunnel DNS check failed" },
    ];
    expect(diagnoseConnection(active, [], events).map((finding) => finding.title)).toEqual(["Tunnel is active"]);
  });

  it("does not mistake the reconnect hint for a firewall failure", () => {
    const status = { ...active, state: "error", last_exit_reason:
      "Tunnel DNS check failed. Check the resolver or increase its timeout — check helper authorization, macOS route/DNS permissions and network connectivity" };
    const titles = diagnoseConnection(status, [], []).map((finding) => finding.title);
    expect(titles).toContain("Tunnel DNS check did not get an answer");
    expect(titles).not.toContain("Route or firewall setup failed");
    expect(titles).not.toContain("Server connection timed out");
  });

  it("explains helper authorization, offline network and server failures", () => {
    const offline: StatusResponse = {
      ...active,
      state: "error",
      last_exit_reason: "network offline (no default route); waiting to reconnect — network changed",
    };
    const offlineFindings = diagnoseConnection(offline, [], []);
    expect(offlineFindings.some((finding) => finding.title === "No default network route")).toBe(true);

    const denied: StatusResponse = {
      ...active,
      state: "error",
      last_exit_reason: "helper permission denied: authorize the privileged utun helper",
    };
    expect(
      diagnoseConnection(denied, [], []).some(
        (finding) => finding.title === "Privileged helper authorization required",
      ),
    ).toBe(true);

    const timeout: StatusResponse = {
      ...active,
      state: "error",
      last_exit_reason: "connecting to 203.0.113.9:443 timed out",
    };
    expect(
      diagnoseConnection(timeout, [], []).some(
        (finding) => finding.title === "Server connection timed out",
      ),
    ).toBe(true);
  });
});
