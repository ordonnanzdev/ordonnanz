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
    const findings = diagnoseConnection(active, logs, events);
    expect(findings.some((finding) => finding.title === "Tunnel is active")).toBe(true);
    expect(findings.some((finding) => finding.title === "Network change detected")).toBe(true);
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
