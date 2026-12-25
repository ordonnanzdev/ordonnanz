import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { DesktopLayoutProvider, type DesktopLayout } from "../desktopLayout";
import type { ConnectionView, ConnectionsResponse, TrafficSnapshot, TrafficUsageResponse } from "../daemonApi";
import { connectionRecommendations } from "../connectionRecommendations";
import type { DesktopPlatform } from "../platform";
import {
  ConnectionsScreen,
  appDisplayName,
  attributionExplanation,
  attributionStatusLabel,
  attributionStatusTone,
  closeReasonLabel,
  computeTrafficRates,
  decisionCountsFromFlows,
  decisionLabel,
  decisionTone,
  filterConnections,
  flowAgeSeconds,
  ingressLabel,
  ruleLabel,
} from "./ConnectionsScreen";

const connections = [
  { id: 1, transport: "tcp", source: "10.0.0.2:50000", destination: "example.com:443", outbound: "proxy", rule: 0, bytes_up: 500, bytes_down: 1200, started_at: 1700000000 },
  { id: 2, transport: "udp", source: "10.0.0.2:5353", destination: "1.1.1.1:53", outbound: "direct", rule: null, bytes_up: 50, bytes_down: 90, started_at: 1700000001 },
];

const nowSeconds = Math.floor(Date.now() / 1000);

const richConnections: ConnectionsResponse = {
  connections: [
    {
      id: 11, transport: "tcp", source: "10.0.0.2:40000", destination: "203.0.113.10:443",
      outbound: "direct", rule: 0, bytes_up: 1024, bytes_down: 2048, started_at: nowSeconds - 90,
      decision: "direct", attribution: "resolved", ingress: "tun", state: "active",
      domain: "example.com", stage: "domain",
      app: {
        name: "ExampleBrowser", executable_path: "/Applications/ExampleBrowser.app/Contents/MacOS/ExampleBrowser",
        bundle_id: "org.example.browser", pid: 4242,
      },
    },
    {
      id: 12, transport: "udp", source: "10.0.0.2:5353", destination: "198.51.100.7:443",
      outbound: "tunnel", rule: null, bytes_up: 50, bytes_down: 70, started_at: nowSeconds - 12,
      decision: "proxy", attribution: "pending", ingress: "local_proxy", state: "active",
      app: null, stage: "ip",
    },
    {
      id: 13, transport: "tcp", source: "10.0.0.2:50000", destination: "[2001:db8::1]:443",
      outbound: "", rule: null, bytes_up: 0, bytes_down: 0, started_at: nowSeconds - 3,
      decision: "pending", attribution: "unsupported", ingress: "tun", state: "active", app: null,
    },
  ],
  total: 3,
  generation: 9,
  recent: [
    {
      id: 10, transport: "tcp", source: "10.0.0.2:39000", destination: "198.51.100.20:443",
      outbound: "direct", rule: 1, bytes_up: 300, bytes_down: 400, started_at: nowSeconds - 60,
      closed_at: nowSeconds - 40, close_reason: "eof", decision: "direct", attribution: "resolved",
      ingress: "tun", state: "closed", domain: "closed.example", stage: "ip",
      app: { name: "ExampleBrowser", executable_path: "/Applications/ExampleBrowser.app/Contents/MacOS/ExampleBrowser", pid: 4242 },
    },
    {
      id: 9, transport: "tcp", source: "10.0.0.2:38000", destination: "203.0.113.99:443",
      outbound: "reject", rule: 0, bytes_up: 0, bytes_down: 0, started_at: nowSeconds - 15,
      closed_at: nowSeconds - 15, close_reason: "rejected", decision: "block", attribution: "unknown",
      ingress: "tun", state: "closed", domain: "blocked.example", stage: "domain", app: null,
    },
  ],
  summary: {
    active: { direct: 1, proxy: 1, blocked: 0, pending: 1, unknown: 0 },
    session: { direct: 2, proxy: 1, blocked: 1, pending: 1, unknown: 1 },
    session_bytes: {
      direct: { up: 1324, down: 2448 },
      proxy: { up: 50, down: 70 },
      blocked: { up: 0, down: 0 },
      unknown: { up: 0, down: 0 },
    },
  },
  apps: [
    {
      app: { name: "ExampleBrowser", executable_path: "/Applications/ExampleBrowser.app/Contents/MacOS/ExampleBrowser", bundle_id: "org.example.browser", pid: 4242 },
      attribution: "resolved", active_flows: 1, session_flows: 2, bytes_up: 1024, bytes_down: 2048,
    },
    {
      app: null, attribution: "unknown", active_flows: 0, session_flows: 1, bytes_up: 10, bytes_down: 20,
    },
    {
      app: null, attribution: "pending", active_flows: 1, session_flows: 1, bytes_up: 0, bytes_down: 0,
    },
  ],
};

const richTraffic: TrafficSnapshot = {
  at: nowSeconds,
  bytes_up: 5000,
  bytes_down: 9000,
  session_bytes_up: 1374,
  session_bytes_down: 2518,
  active_connections: 3,
};

const richUsage: TrafficUsageResponse = {
  active_profile: "work",
  session_bytes_up: 1374,
  session_bytes_down: 2518,
  lifetime_bytes_up: 5000,
  lifetime_bytes_down: 9000,
  current_month: "2026-12",
  profiles: [{ profile: "work", bytes_up: 5000, bytes_down: 9000 }],
  months: [
    {
      month: "2026-12", bytes_up: 5000, bytes_down: 9000,
      profiles: [{ profile: "work", bytes_up: 5000, bytes_down: 9000 }],
    },
    {
      month: "2026-11", bytes_up: 300, bytes_down: 700,
      profiles: [{ profile: "gaming", bytes_up: 300, bytes_down: 700 }],
    },
  ],
};

const render = (element: ReactElement, layout: DesktopLayout = "detailed") =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider><DesktopLayoutProvider initialLayout={layout}>{element}</DesktopLayoutProvider></I18nProvider>
    </ThemeProvider>,
  );

const observedTorrent: ConnectionView = {
  ...richConnections.connections[0],
  destination: "192.0.2.10:51413",
  domain: null,
  app: { name: "qBittorrent", executable_path: "C:\\Apps\\qBittorrent.exe" },
};

describe("Connections recommendations", () => {
  it("shows a verified torrent destination at the bottom, regardless of flow filters", () => {
    const html = render(
      <ConnectionsScreen
        initialTraffic={richTraffic}
        initialConnections={{ ...richConnections, connections: [], recent: [{
          ...observedTorrent, state: "closed", closed_at: nowSeconds - 20, close_reason: "eof",
        }] }}
        initialQuery="unrelated search"
      />,
    );
    const panel = html.slice(html.lastIndexOf("<section"));
    expect(panel).toContain("Recommendations");
    expect(panel).toContain("<strong>Torrent app traffic</strong>");
    expect(panel).toContain("192.0.2.10:51413");
    expect(panel).toContain("Peers can see your public IP on Direct.");
  });

  it.each<Partial<ConnectionView>>([
    { decision: "proxy" },
    { decision: "block" },
    { bytes_down: 0 },
    { bytes_down: undefined },
    { state: undefined, close_reason: "eof" },
    { bytes_up: 0 },
    { started_at: nowSeconds - 301 },
    { state: "closed", close_reason: "error" },
    { attribution: "unknown" },
  ])("holds back Direct advice without qualifying evidence (%o)", (change) => {
    const evidence = { ...observedTorrent, ...change };
    const otherTraffic = richConnections.connections[0];
    expect(connectionRecommendations([evidence, otherTraffic], "windows", nowSeconds).verified).toEqual([]);
  });

  it("warns about VPN torrent restrictions when only proxied traffic is observed", () => {
    const html = render(
      <ConnectionsScreen
        initialTraffic={richTraffic}
        initialConnections={{ ...richConnections, connections: [{ ...observedTorrent, decision: "proxy" }] }}
      />,
    );
    expect(html).toContain("Some VPN servers block torrent traffic.");
    expect(html).not.toContain("<strong>Torrent app traffic</strong>");
  });

  it.each([
    ["windows", "Download.WindowsUpdate.Com.", "Windows Update"],
    ["macos", "swcdn.apple.com", "macOS Software Update"],
    ["linux", "security.ubuntu.com", "Ubuntu package updates"],
    ["linux", "deb.debian.org", "Debian package updates"],
    ["linux", "geo.mirror.pkgbuild.com", "Arch Linux package updates"],
  ] satisfies [DesktopPlatform, string, string][])("scopes %s update advice for %s to the matching OS", (platform, domain, service) => {
    const flow = { ...richConnections.connections[0], domain };
    for (const host of ["windows", "macos", "linux", "other"] as const) {
      const { verified } = connectionRecommendations([flow], host, nowSeconds);
      expect(verified.map((entry) => entry.service)).toEqual(host === platform ? [service] : []);
    }
    expect(connectionRecommendations([{ ...flow, bytes_down: 0 }], platform, nowSeconds).verified).toEqual([]);
  });

  it("ignores domains that only resemble an update host", () => {
    const flow = { ...richConnections.connections[0], domain: "fakewindowsupdate.com" };
    expect(connectionRecommendations([flow], "windows", nowSeconds).verified).toEqual([]);
  });

  it.each([{ initialStale: true }, { initialPaused: true }])("hides recommendations while the snapshot is frozen (%o)", (props) => {
    const html = render(
      <ConnectionsScreen
        {...props}
        initialTraffic={richTraffic}
        initialConnections={{ ...richConnections, connections: [observedTorrent] }}
      />,
    );
    expect(html).not.toContain("<strong>Torrent app traffic</strong>");
    expect(html).toContain("Connections to check for recent Direct traffic.");
  });
});

describe("connections and traffic monitoring", () => {
  it("computes traffic rates and filters flows", () => {
    expect(computeTrafficRates(null, { at: 10, bytes_up: 10, bytes_down: 10, active_connections: 0 })).toEqual({ upBps: 0, downBps: 0 });
    expect(computeTrafficRates(
      { at: 10, bytes_up: 100, bytes_down: 200, active_connections: 1 },
      { at: 20, bytes_up: 600, bytes_down: 1200, active_connections: 2 },
    )).toEqual({ upBps: 50, downBps: 100 });
    expect(filterConnections(connections, "all", "")).toHaveLength(2);
    expect(filterConnections(connections, "udp", "").map((item) => item.id)).toEqual([2]);
    expect(filterConnections(connections, "all", "example")).toHaveLength(1);
    expect(filterConnections(connections, "all", "direct")).toHaveLength(1);
  });

  it("exposes stable helpers for outcomes, attribution and close labels", () => {
    const counts = decisionCountsFromFlows([
      { ...connections[0], decision: "direct" },
      { ...connections[0], id: 3, decision: "proxy" },
      { ...connections[0], id: 4, decision: "block" },
      { ...connections[0], id: 5, decision: "pending" },
      { ...connections[0], id: 6, decision: "unknown" },
      { ...connections[0], id: 7 },
    ]);
    expect(counts).toEqual({ direct: 1, proxy: 1, blocked: 1, pending: 1, unknown: 2 });
    expect(appDisplayName(null)).toBe("Unknown app");
    expect(appDisplayName({ name: "  " })).toBe("Unknown app");
    expect(appDisplayName({ name: "Browser" })).toBe("Browser");
    expect(attributionStatusLabel("resolved")).toBe("Resolved");
    expect(attributionStatusLabel("pending")).toBe("Pending lookup");
    expect(attributionStatusLabel("unsupported")).toBe("Unsupported on this platform");
    expect(attributionStatusLabel("unknown")).toBe("Unknown app");
    expect(attributionStatusTone("resolved")).toBe("success");
    expect(attributionStatusTone("pending")).toBe("warning");
    expect(attributionStatusTone("unknown")).toBe("neutral");
    expect(attributionExplanation("unknown")).toContain("never guessed");
    expect(ingressLabel("tun")).toBe("TUN");
    expect(ingressLabel("local_proxy")).toBe("Local proxy");
    expect(ingressLabel(null)).toBe("Not reported");
    expect(decisionLabel({ ...connections[0], decision: "block" })).toBe("Blocked");
    expect(decisionLabel({ ...connections[0] })).toBe("Not reported");
    expect(decisionTone({ ...connections[0], decision: "block" })).toBe("danger");
    expect(ruleLabel({ ...connections[0], rule: 0 })).toBe("#1");
    expect(ruleLabel({ ...connections[0], rule: null })).toBe("final rule");
    expect(flowAgeSeconds({ ...connections[0], started_at: 100, closed_at: 160 }, 999)).toBe(60);
    expect(flowAgeSeconds({ ...connections[0], started_at: 100, closed_at: undefined }, 160)).toBe(60);
    expect(closeReasonLabel({ ...connections[0], close_reason: "eof" })).toBe("eof");
    expect(closeReasonLabel({ ...connections[0], decision: "block", close_reason: undefined })).toBe("blocked by policy");
  });

  it("renders traffic totals, rates, table rows and empty state", () => {
    const html = render(
      <ConnectionsScreen
        initialTraffic={{
          at: 1700000100, bytes_up: 1536, bytes_down: 4096,
          session_bytes_up: 512, session_bytes_down: 1024, active_connections: 2,
        }}
        initialConnections={{ connections, total: 2, generation: 3 }}
        initialUsage={{
          active_profile: "work",
          session_bytes_up: 512, session_bytes_down: 1024,
          lifetime_bytes_up: 1536, lifetime_bytes_down: 4096,
          current_month: "2026-12",
          profiles: [{ profile: "work", bytes_up: 1536, bytes_down: 4096 }],
          months: [
            {
              month: "2026-12", bytes_up: 1536, bytes_down: 4096,
              profiles: [{ profile: "work", bytes_up: 1536, bytes_down: 4096 }],
            },
            {
              month: "2026-11", bytes_up: 300, bytes_down: 700,
              profiles: [{ profile: "gaming", bytes_up: 300, bytes_down: 700 }],
            },
          ],
        }}
      />,
    );
    expect(html).toContain("1.5 KiB");
    expect(html).toContain("4 KiB");
    expect(html).toContain("Uploaded (session)");
    expect(html).toContain("Lifetime uploaded");
    expect(html).toContain("example.com:443");
    expect(html).toContain("1.1.1.1:53");
    expect(html).toContain("Live connections");
    expect(html).toContain("Up rate");
    expect(html).toContain("Search flows");
    expect(html).toContain("Monthly usage");
    expect(html).toContain("2026-12 (current)");
    expect(html).toContain("Profile / config");
    expect(html).toContain("Month total");
    expect(html).toContain("5.5 KiB");

    const empty = render(
      <ConnectionsScreen
        initialTraffic={{ at: 1, bytes_up: 0, bytes_down: 0, active_connections: 0 }}
        initialConnections={{ connections: [], total: 0, generation: 0 }}
      />,
    );
    expect(empty).toContain("No active connections");
  });

  it("renders live mixed flows, outcome bytes, per-app usage and blocked recent attempts", () => {
    const html = render(
      <ConnectionsScreen
        initialTraffic={richTraffic}
        initialConnections={richConnections}
        initialUsage={richUsage}
      />,
    );
    expect(html).toContain("Outcome summary");
    const outcomeTable = html.match(/<table class="ui-table connections-outcomes">.*?<\/table>/)?.[0];
    expect(outcomeTable).toContain(">Routing outcomes</caption>");
    for (const decision of ["Direct", "Proxy", "Blocked", "Pending", "Unknown"]) {
      expect(outcomeTable).toContain(`<th scope="row"><div class="connections-outcomes__label"><span>${decision}</span>`);
    }
    expect(outcomeTable).not.toContain("ui-tone--");
    expect(html).toContain("Active now");
    expect(html).toContain("Session flows");
    expect(html).toContain("Session bytes");
    expect(html).toContain("Included in Unknown");
    expect(html).toContain("Rejected by a routing rule before any data is forwarded");
    expect(html).toContain("What these numbers mean:");
    expect(html).toContain("Unknown app");

    expect(html).toContain("Applications this session");
    expect(html).toContain("ExampleBrowser");
    expect(html).toContain("/Applications/ExampleBrowser.app/Contents/MacOS/ExampleBrowser");
    expect(html).toContain("org.example.browser");
    expect(html).toContain("PID 4242");
    expect(html).toContain("Resolved");
    expect(html).toContain("Pending lookup");
    expect(html).toContain("Unsupported on this platform");
    expect(html).toContain("Matched from the OS socket and process tables.");
    expect(html).toContain("No matching socket, hidden process or permission denied; never guessed.");
    expect(html).toContain("3 KiB");

    expect(html).toContain("Active flows");
    expect(html).toContain("example.com");
    expect(html).toContain("203.0.113.10:443");
    expect(html).toContain("Domain:");
    expect(html).toContain("[2001:db8::1]:443");
    expect(html).toContain("Local proxy");
    expect(html).toContain("TUN");
    expect(html).toContain("Direct");
    expect(html).toContain("Proxy");
    expect(html).toContain("Pending");

    expect(html).toContain("Recent closed and blocked flows");
    expect(html).toContain("blocked.example");
    expect(html).toContain("rejected");
    expect(html).toContain("↑ 0 B · ↓ 0 B");
    expect(html).toContain("final rule");
    expect(html).toContain("#1");
    expect(html).toContain("stage: domain");
    expect(html).toContain("1m");

    expect(html).toContain("Active flows (live)</dt><dd><span dir=\"ltr\">3</span></dd>");
    expect(html).not.toContain("undefined");
    expect(html).not.toContain("NaN");
  });

  it("tolerates older daemon connections payloads with explicit unavailable states", () => {
    const html = render(
      <ConnectionsScreen
        initialTraffic={{
          at: 1700000100, bytes_up: 1536, bytes_down: 4096,
          session_bytes_up: 512, session_bytes_down: 1024, active_connections: 2,
        }}
        initialConnections={{ connections, total: 2, generation: 3 }}
      />,
    );
    expect(html).toContain("This daemon build does not report session outcome summaries");
    expect(html).toContain("Per-app usage is not reported by this daemon");
    expect(html).toContain("Recent flows are not reported by this daemon");
    expect(html).toContain("Not reported");
    expect(html).not.toContain("undefined");
    expect(html).not.toContain("null");
  });

  it("keeps unavailable outcome totals and flow metadata out of the Compact tables", () => {
    const html = render(
      <ConnectionsScreen initialTraffic={richTraffic} initialUsage={richUsage}
        initialConnections={{ ...richConnections, summary: undefined, apps: undefined }} />,
      "compact",
    );
    const outcomes = html.match(/<table class="ui-table connections-outcomes">.*?<\/table>/)?.[0];
    expect(outcomes).toContain("Active now");
    expect(outcomes).toContain('aria-label="About Direct traffic"');
    expect(outcomes).not.toContain("Session flows");
    expect(outcomes).not.toContain("Not reported");
    expect(html).toContain("This daemon does not report session totals by decision.");
    expect(html).toContain("Traffic totals and rates");
    expect(html).toContain("App usage unavailable");
    expect(html).not.toContain("Update the daemon to see bounded per-app session usage");
    expect(html).toContain('aria-label="Details for flow ');
    expect(html).not.toContain('<th scope="col">Source</th>');
    expect(html).not.toContain('<th scope="col">Ingress</th>');
    expect(html.indexOf("Monthly usage")).toBeGreaterThan(html.indexOf("Recent closed and blocked flows"));
  });

  it("shows empty disconnected states for all sections", () => {
    const html = render(
      <ConnectionsScreen
        initialTraffic={{ at: 10, bytes_up: 0, bytes_down: 0, session_bytes_up: 0, session_bytes_down: 0, active_connections: 0 }}
        initialConnections={{
          connections: [], total: 0, generation: 7, recent: [], apps: [],
          summary: {
            active: { direct: 0, proxy: 0, blocked: 0, pending: 0, unknown: 0 },
            session: { direct: 0, proxy: 0, blocked: 0, pending: 0, unknown: 0 },
            session_bytes: {
              direct: { up: 0, down: 0 }, proxy: { up: 0, down: 0 },
              blocked: { up: 0, down: 0 }, unknown: { up: 0, down: 0 },
            },
          },
        }}
      />,
    );
    expect(html).toContain("No active connections");
    expect(html).toContain("No recent closed or blocked flows");
    expect(html).toContain("No per-app usage yet");
    expect(html).toContain("Connect a profile and route traffic through the daemon to see flows here.");
    expect(html).not.toContain("undefined");
  });

  it("renders paused, stale and error states honestly", () => {
    const paused = render(
      <ConnectionsScreen
        initialTraffic={richTraffic}
        initialConnections={richConnections}
        initialUsage={richUsage}
        initialPaused
      />,
    );
    expect(paused).toContain("Updates paused; totals are frozen until resumed or refreshed.");
    expect(paused).toContain("aria-pressed=\"true\"");
    expect(paused).toContain("Resume");

    const stale = render(
      <ConnectionsScreen
        initialTraffic={richTraffic}
        initialConnections={richConnections}
        initialUsage={richUsage}
        initialStale
        initialError="EPERM daemon unavailable"
      />,
    );
    expect(stale).toContain("role=\"alert\"");
    expect(stale).toContain("Data may be stale: EPERM daemon unavailable");
    expect(stale).not.toContain("undefined");
  });

  it("shares query tokens and quick outcome/transport filters across active and recent flows", () => {
    const html = render(
      <ConnectionsScreen
        initialTraffic={richTraffic}
        initialConnections={richConnections}
        initialUsage={richUsage}
        initialQuery="udp proxy 198.51.100.0/24 tunnel"
      />,
    );
    expect(html).toContain("Showing 1 of 3 active flows.");
    expect(html).toContain("Active filters: udp proxy 198.51.100.0/24 tunnel");
    expect(html).toContain("No recent flows match the filter");
    expect(html).toContain("Reset filters");

    const quick = render(
      <ConnectionsScreen
        initialTraffic={richTraffic}
        initialConnections={richConnections}
        initialUsage={richUsage}
        initialTransport="tcp"
        initialOutcome="blocked"
      />,
    );
    expect(quick).toContain("No connections match the filter");
    expect(quick).toContain("Active filters: tcp blocked");
    expect(quick).toContain("Showing 1 of 2 recent flows.");
    expect(quick).toContain("blocked.example");
    expect(quick).toContain("Reset filters");

    const noMatch = render(
      <ConnectionsScreen
        initialTraffic={richTraffic}
        initialConnections={richConnections}
        initialUsage={richUsage}
        initialQuery="udp blocked"
      />,
    );
    expect(noMatch).toContain("No connections match the filter");
    expect(noMatch).toContain("No recent flows match the filter");
    expect(noMatch).toContain("Active filters: udp blocked");
    expect(noMatch.match(/data-shortcut="connections\.reset"/g)).toHaveLength(1);
  });

  it("keeps RTL direction, table captions, focusable controls and LTR endpoints accessible", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider initialLanguage="en" initialDirection="rtl">
          <DesktopLayoutProvider initialLayout="detailed">
            <ConnectionsScreen
              initialTraffic={richTraffic}
              initialConnections={richConnections}
              initialUsage={richUsage}
            />
          </DesktopLayoutProvider>
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("dir=\"rtl\"");
    expect(html).toContain("lang=\"en\"");
    expect(html).toContain("Connections");
    expect(html).toContain("role=\"note\"");
    expect(html).toContain("<caption class=\"ui-visually-hidden\">Routing outcomes</caption>");
    expect(html).toContain("<caption class=\"ui-visually-hidden\">Live connections (active flows)</caption>");
    expect(html).toContain("<caption class=\"ui-visually-hidden\">Recent closed and blocked flows</caption>");
    expect(html).toContain("<caption class=\"ui-visually-hidden\">Applications this session</caption>");
    expect(html).toContain("scope=\"col\"");
    expect(html).toContain("class=\"ui-code\" dir=\"ltr\"");
    expect(html).toContain("type=\"button\"");
    expect(html).toContain("log-table-wrap");
  });
});
