import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import type {
  ConnectionView,
  NetworkMapResponse,
  ProxyStatusResponse,
  RoutingConfigResponse,
} from "../daemonApi";
import type { StatusResponse } from "../bridge/types";
import { buildRoutingGraph } from "../routingGraph";
import {
  RoutingSystemScreen,
  buildRoutingQueryHighlights,
  formatMapTime,
  platformName,
  routeDestination,
} from "./RoutingSystemScreen";

const map: NetworkMapResponse = {
  platform: "macos",
  hostname: "test-mac",
  generated_at: 1765800000,
  default_routes: [
    { family: "ipv4", destination: "default", gateway: "192.168.1.1", interface: "en0", metric: null, flags: ["U", "G"] },
  ],
  interfaces: [
    {
      name: "en0",
      description: "Wi-Fi",
      kind: "wireless",
      up: true,
      mac_address: "aa:bb:cc:dd:ee:ff",
      mtu: 1500,
      addresses: [
        { family: "ipv4", address: "192.168.1.20", prefix_len: 24, scope: null },
        { family: "ipv6", address: "fe80::1", prefix_len: 64, scope: "link-local" },
      ],
    },
    {
      name: "lo0",
      description: null,
      kind: "loopback",
      up: true,
      mac_address: null,
      mtu: 16384,
      addresses: [{ family: "ipv4", address: "127.0.0.1", prefix_len: 8, scope: "host" }],
    },
  ],
  routes: [
    { family: "ipv4", destination: "default", gateway: "192.168.1.1", interface: "en0", metric: null, flags: ["U", "G"] },
    { family: "ipv4", destination: "192.168.1.0/24", gateway: null, interface: "en0", metric: null, flags: ["L"] },
  ],
  dns: { servers: ["1.1.1.1", "8.8.8.8"], search_domains: ["lan"], source: "scutil --dns" },
  proxy: {
    http_proxy: "http://127.0.0.1:2090",
    https_proxy: "http://127.0.0.1:2090",
    socks_proxy: null,
    auto_config_url: null,
    bypass: ["*.local"],
    source: "scutil --proxy",
  },
  detected_apps: [],
  conflicts: [],
  orphans: [],
  notes: [],
};

const activeStatus: StatusResponse = {
  state: "active",
  profile: "work",
  since: 1765800000,
  bytes_up: 1024,
  bytes_down: 2048,
  resolver: "captured-local",
  last_exit_reason: null,
  last_profile: "work",
  generation: 2,
};

const activeProxy: ProxyStatusResponse = {
  running: true,
  mode: "system-proxy",
  bind: "127.0.0.1:2090",
  port: 2090,
  protocols: ["http", "socks5"],
  detail: "listening",
};

const routingConfig: RoutingConfigResponse = {
  generation: 4,
  config: {
    config_version: 1,
    outbounds: [{ type: "vless", tag: "proxy" }],
    route: {
      rules: [
        {
          outbound: "direct",
          ip_cidr: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
          domain_suffix: [".local"],
        },
        { outbound: "direct", geosite: ["geosite-ir"], geoip: ["geoip-ir"] },
        { outbound: "reject", domain_suffix: ["ads.example"] },
        { outbound: "proxy", domain: ["tunnel.example"] },
      ],
      final: "proxy",
    },
  },
};

const liveConnections: ConnectionView[] = [
  {
    id: 1, transport: "tcp", source: "10.0.0.2:40000", destination: "203.0.113.10:443",
    outbound: "direct", rule: 0, bytes_up: 100, bytes_down: 200, started_at: 1,
    decision: "direct", attribution: "resolved", ingress: "tun", domain: "example.com", stage: "ip",
    app: { name: "ExampleBrowser", executable_path: "/Applications/ExampleBrowser.app/Contents/MacOS/ExampleBrowser", pid: 42 },
  },
  {
    id: 2, transport: "udp", source: "10.0.0.2:5353", destination: "198.51.100.7:443",
    outbound: "proxy", rule: 3, bytes_up: 50, bytes_down: 70, started_at: 2,
    decision: "proxy", attribution: "pending", ingress: "local_proxy", domain: "tunnel.example", stage: "domain",
    app: null,
  },
];

describe("routing system network map", () => {
  it("shows active balancer members, latency and the configured backup", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen
            initialMap={map}
            initialBalancerStatus={{
              generation: 4,
              groups: [{ tag: "pool", strategy: "least_ping", members: ["east", "west"], fallback: "backup",
                last_selection: { outcome: "fallback", outbound: "backup" } }],
              outbounds: [
                { tag: "east", health: "healthy", age_ms: 10, latency_ms: 24, samples: 3, failures: 0 },
                { tag: "west", health: "stale", age_ms: 3000, latency_ms: null, samples: null, failures: null },
                { tag: "backup", health: "unmonitored", age_ms: null, latency_ms: null, samples: null, failures: null },
              ],
            }}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Balancer health");
    expect(html).toContain('aria-label="pool"');
    expect(html).toContain("Lowest latency");
    expect(html).toContain("Healthy");
    expect(html).toContain("24 ms");
    expect(html).toContain("Result expired");
    expect(html).toContain("Configured backup");
    expect(html).toContain("Backup selected");
    expect(html).toContain("Probes off");
  });

  it("distinguishes an idle session from unavailable balancer health", () => {
    const render = (initialBalancerStatus: React.ComponentProps<typeof RoutingSystemScreen>["initialBalancerStatus"]) =>
      renderToStaticMarkup(
        <ThemeProvider>
          <I18nProvider>
            <RoutingSystemScreen initialMap={map} initialBalancerStatus={initialBalancerStatus} />
          </I18nProvider>
        </ThemeProvider>,
      );
    const idle = render({ generation: null, groups: [], outbounds: [] });
    expect(idle).toContain("Connect a profile with an outbound group");
    expect(idle).not.toContain("Could not read balancer health");
    expect(render(null)).toContain("Could not read balancer health");
    expect(render(undefined)).toContain("Reading balancer health");
  });

  it("formats platform labels and route destinations", () => {
    expect(platformName("macos")).toBe("macOS");
    expect(platformName("linux")).toBe("Linux");
    expect(platformName("windows")).toBe("Windows");
    expect(routeDestination(map.routes[0])).toContain("all traffic");
    expect(formatMapTime(1765800000)).toContain("2025-12-15");
  });

  it("renders the complete OS map with interfaces, routes, DNS, proxy and notes", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen
            initialMap={{
              ...map,
              notes: ["resolvectl unavailable; using /etc/resolv.conf"],
            }}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Operating system network map");
    expect(html).toContain("macOS");
    expect(html).toContain("test-mac");
    expect(html).toContain("Default routes");
    expect(html).toContain("192.168.1.1");
    expect(html).toContain("Wi-Fi");
    expect(html).toContain("aa:bb:cc:dd:ee:ff");
    expect(html).toContain("192.168.1.20/24");
    expect(html).toContain("fe80::1/64 (link-local)");
    expect(html).toContain("192.168.1.0/24");
    expect(html).toContain("1.1.1.1");
    expect(html).toContain("Search domains");
    expect(html).toContain("http://127.0.0.1:2090");
    expect(html).toContain("*.local");
    expect(html).toContain("resolvectl unavailable");
    expect(html).toContain("Refresh");
  });

  it("builds the network flow graph with bypass, tunnel, block and DNS paths", () => {
    const graph = buildRoutingGraph(map, activeStatus, activeProxy, routingConfig);
    expect(graph.modeLabel).toBe("System proxy (proxy only)");
    expect(graph.active).toBe(true);
    expect(graph.tunConfigured).toBe(false);
    expect(graph.tunActive).toBe(false);
    expect(graph.localProxyConfigured).toBe(true);
    expect(graph.localProxyActive).toBe(true);
    expect(graph.osProxyConfigured).toBe(true);
    expect(graph.osProxyActive).toBe(true);
    expect(graph.bypassRules).toHaveLength(2);
    expect(graph.tunnelRules).toHaveLength(1);
    expect(graph.blockRules).toHaveLength(1);
    expect(graph.finalOutbound).toBe("proxy");
    expect(graph.finalAction).toBe("tunnel");
    expect(graph.appliedGeneration).toBe(4);
    expect(graph.bypassRules[1].summary).toBe("geosite=geosite-ir geoip=geoip-ir");
    expect(graph.bypassRules[1].matchers).toEqual(["geosite: geosite-ir", "geoip: geoip-ir"]);
    expect(graph.blockRules[0].matchers).toEqual(["domain_suffix: ads.example"]);
    expect(graph.osProxyBypass).toEqual(["*.local"]);
    expect(graph.defaultInterface).toBe("en0");
    expect(graph.dnsServers).toContain("1.1.1.1");

    const noConfig = buildRoutingGraph(map, null, null, null);
    expect(noConfig.hasAppliedConfig).toBe(false);
    expect(noConfig.rules).toHaveLength(0);
    expect(noConfig.finalOutbound).toBe("not configured");
    expect(noConfig.modeLabel).toBe("Mode not reported");
  });

  it("renders flow graph nodes, bypass tags and rules, outcomes and DNS path", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen
            initialMap={map}
            initialStatus={activeStatus}
            initialProxy={activeProxy}
            initialRoutingConfig={routingConfig}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Network flow overview");
    expect(html).toContain("Network data flow overview");
    expect(html).toContain("Device &amp; apps");
    expect(html).toContain("Capture layers");
    expect(html).toContain("TUN");
    expect(html).toContain("Local proxy");
    expect(html).toContain("127.0.0.1:2090");
    expect(html).toContain("OS proxy");
    expect(html).toContain("http://127.0.0.1:2090");
    expect(html).toContain("OS proxy bypass: *.local");
    expect(html).toContain("Routing Core");
    expect(html).toContain("System proxy (proxy only)");
    expect(html).toContain("profile work");
    expect(html).toContain("applied gen 4");
    expect(html).toContain("#1 bypass → direct");
    expect(html).toContain("#2 bypass → direct");
    expect(html).toContain("geosite=geosite-ir geoip=geoip-ir");
    expect(html).toContain("geosite: geosite-ir");
    expect(html).toContain("geoip: geoip-ir");
    expect(html).toContain("ip_cidr=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16");
    expect(html).toContain("ip_cidr (3)");
    expect(html).toContain("Final fallback");
    expect(html).toContain("Bypass lane");
    expect(html).toContain("2 direct rule(s) bypass the tunnel");
    expect(html).toContain("Direct / bypass");
    expect(html).toContain("Tunnel lane");
    expect(html).toContain("1 rule(s) routed to the tunnel");
    expect(html).toContain("VLESS tunnel");
    expect(html).toContain("Final fallback → proxy");
    expect(html).toContain("Block lane");
    expect(html).toContain("1 rule(s) reject traffic");
    expect(html).toContain("Blocked / reject");
    expect(html).toContain("DNS path");
    expect(html).toContain("captured resolver (captured-local)");
    expect(html).toContain("1.1.1.1, 8.8.8.8");
  });

  it("renders an empty-flow explanation when no routing config is applied", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen initialMap={map} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Network flow overview");
    expect(html).toContain("No applied routing rules");
    expect(html).toContain("not configured");
    expect(html).toContain("Mode not reported");
    expect(html).toContain("No direct bypass rules applied");
  });

  it("highlights matching rules, capture layers and outcomes using the shared flow query", () => {
    const graph = buildRoutingGraph(map, activeStatus, activeProxy, routingConfig);
    const tcp = buildRoutingQueryHighlights(graph, liveConnections, "tcp");
    expect(tcp.active).toBe(true);
    expect(tcp.matchedFlows.map((flow) => flow.id)).toEqual([1]);
    expect([...tcp.matchedCapture]).toEqual(["tun"]);
    expect([...tcp.matchedActions]).toEqual(["bypass"]);
    expect(tcp.matchedRuleIndexes.has(0)).toBe(true);

    const blocked = buildRoutingQueryHighlights(graph, liveConnections, "blocked ads.example");
    expect(blocked.matchedFlows).toEqual([]);
    expect([...blocked.matchedActions]).toEqual(["block"]);
    expect([...blocked.matchedRuleIndexes]).toEqual([2]);

    const proxy = buildRoutingQueryHighlights(graph, liveConnections, "udp tunnel.example");
    expect(proxy.matchedFlows.map((flow) => flow.id)).toEqual([2]);
    expect([...proxy.matchedCapture]).toEqual(["local_proxy"]);
    expect([...proxy.matchedActions]).toEqual(["tunnel"]);
    expect(proxy.matchedRuleIndexes.has(3)).toBe(true);
  });

  it("adds a shared query bar, matched counts, highlights and Connections navigation", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen
            initialMap={map}
            initialStatus={activeStatus}
            initialProxy={activeProxy}
            initialRoutingConfig={routingConfig}
            initialConnections={liveConnections}
            initialQuery="tcp direct"
            onOpenConnections={() => undefined}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Search flows and rules");
    expect(html).toContain("value=\"tcp direct\"");
    expect(html).toContain("Matched 1 of 2 live flows and");
    expect(html).toContain("Active filters");
    expect(html).toContain("Open in Connections");
    expect(html).toContain("Reset search");
    expect(html).toContain("flow-node--match");
    expect(html).toContain("flow-node--dimmed");
    expect(html).toContain("flow-node__chip--match");
    expect(html).toContain("data-rule-match=\"true\"");
    expect(html).toContain("OS map does not match the current search.");
    expect(html).toContain("OS map search: no entry matches the current query.");
  });

  it("keeps offline live-flow filtering explicit while saved rules and OS map search still work", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen
            initialMap={map}
            initialStatus={null}
            initialProxy={null}
            initialRoutingConfig={routingConfig}
            initialConnections={null}
            initialQuery="blocked ads.example"
            onOpenConnections={() => undefined}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Live flow filtering is unavailable while the core is offline; OS map and saved rule search still work.");
    expect(html).toContain("Matched 1 of 4");
    expect(html).toContain("Open in Connections");
    expect(html).toContain("data-rule-match=\"true\"");
    expect(html).toContain("flow-node--match");
    expect(html).toContain("flow-node--dimmed");
  });

  it("renders the network overview as an interactive flow-chart canvas with keyboard controls and table fallback", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen
            initialMap={map}
            initialStatus={activeStatus}
            initialProxy={activeProxy}
            initialRoutingConfig={routingConfig}
            initialConnections={liveConnections}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("flow-canvas");
    expect(html).toContain("flow-canvas__viewport");
    expect(html).toContain("role=\"region\"");
    expect(html).toContain("tabindex=\"0\"");
    expect(html).toContain("Interactive flow chart. Drag or use arrow keys to pan, plus and minus to zoom, zero to fit, Tab to focus nodes.");
    expect(html).toContain("flow-canvas__edges");
    expect(html).toContain("flow-edge__line");
    expect(html).toContain("flow-edge__arrow");
    expect(html).toContain("flow-edge-label");
    expect(html).toContain("Flow canvas controls");
    expect(html).toContain("Zoom in");
    expect(html).toContain("Zoom out");
    expect(html).toContain("Fit view");
    expect(html).toContain("Reset view");
    expect(html).toContain("Flow state legend");
    expect(html).toContain("Table view of flow graph");
    expect(html).toContain("Flow nodes and live state");
    expect(html).toContain("Flow paths and states");
    expect(html).toContain("Routing rules and matchers");
    expect(html).toContain("aria-pressed=\"false\"");
    expect(html).toContain("data-node-id=\"routing_core\"");
    expect(html).toContain("data-node-id=\"blocked\"");
    expect(html).toContain("data-node-id=\"internet\"");
  });

  it("renders an unavailable map state with retry", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen initialError="EIO: OS collector unavailable" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Network map unavailable");
    expect(html).toContain("EIO: OS collector unavailable");
    expect(html).toContain("Retry");
  });

  it("shows detected third-party VPN software with evidence and conflict warnings", () => {
    const detectedMap: NetworkMapResponse = {
      ...map,
      detected_apps: [
        {
          id: "xray-core",
          name: "Xray-core",
          kind: "proxy-core",
          running: true,
          pids: [700],
          ports: [10808, 10809],
          path: "/usr/local/bin/xray",
          sources: ["process", "port"],
          evidence: ["running process: /usr/local/bin/xray (pid 700)", "listening on port 10809 (pid 700)"],
        },
        {
          id: "throne",
          name: "Throne",
          kind: "vpn-client",
          running: false,
          pids: [],
          ports: [],
          path: "/Applications/Throne.app",
          sources: ["app"],
          evidence: ["installed application: /Applications/Throne.app"],
        },
      ],
      conflicts: [
        {
          code: "system-proxy",
          severity: "warning",
          app_id: "xray-core",
          app_name: "Xray-core",
          detail: "127.0.0.1:10809",
          summary: "The operating system proxy points to 127.0.0.1:10809, which is in use by Xray-core.",
        },
        {
          code: "tunnel-interface",
          severity: "warning",
          app_id: null,
          app_name: null,
          detail: "utun4",
          summary:
            "The default ipv4 route goes through tunnel interface utun4 while ordonnanz is not connected; another VPN client may be routing traffic.",
        },
      ],
    };
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen initialMap={detectedMap} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Other VPN and proxy software");
    expect(html).toContain("2 detected");
    expect(html).toContain("1 running");
    expect(html).toContain("2 detected (1 running)");
    expect(html).toContain("Xray-core");
    expect(html).toContain("Proxy core");
    expect(html).toContain("Running");
    expect(html).toContain("Throne");
    expect(html).toContain("VPN client");
    expect(html).toContain("Not running");
    expect(html).toContain("Installed, but no matching process is running right now.");
    expect(html).toContain("Local ports: 10808, 10809");
    expect(html).toContain("running process: /usr/local/bin/xray (pid 700)");
    expect(html).toContain("installed application: /Applications/Throne.app");
    expect(html).toContain("Possible conflicts with ordonnanz");
    expect(html).toContain("The operating system proxy points to 127.0.0.1:10809, which is in use by Xray-core.");
    expect(html).toContain("utun4");
    expect(html).toContain("disconnect it in that app or in system settings");
    expect(html).toContain("Review cleanup");
  });

  it("offers individual macOS scoped route removal without repeating legacy warnings", () => {
    const scopedMap: NetworkMapResponse = {
      ...map,
      default_routes: [
        ...map.default_routes,
        { family: "ipv6", destination: "default", gateway: "fe80::1%utun4", interface: "utun4", flags: ["U", "G", "I"] },
        { family: "ipv6", destination: "default", gateway: "fe80::1%utun5", interface: "utun5", flags: ["U", "G"] },
      ],
      conflicts: [{ code: "tunnel-interface", severity: "warning", detail: "utun4", summary: "Old scoped conflict" }],
      orphans: [{ kind: "tunnel-route", target: "utun4", status: "protected", reason: "Old guessed owner" }],
    };
    try {
      vi.stubGlobal("navigator", { userAgent: "Macintosh" });
      const html = renderToStaticMarkup(
        <ThemeProvider><I18nProvider><RoutingSystemScreen initialMap={scopedMap} /></I18nProvider></ThemeProvider>,
      );
      expect(html).toContain('aria-label="Remove route on utun4"');
      expect(html).not.toContain('aria-label="Remove route on utun5"');
      expect(html).not.toContain("Old scoped conflict");
      expect(html).not.toContain("Old guessed owner");
      vi.stubGlobal("navigator", { userAgent: "Windows NT 10.0" });
      const other = renderToStaticMarkup(
        <ThemeProvider><I18nProvider><RoutingSystemScreen initialMap={scopedMap} /></I18nProvider></ThemeProvider>,
      );
      expect(other).not.toContain('aria-label="Remove route on utun4"');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("shows orphan leftovers with user-initiated cleanup, kept and manual-check statuses", () => {
    const orphanMap: NetworkMapResponse = {
      ...map,
      orphans: [
        {
          kind: "process",
          target: "Xray-core",
          pid: 700,
          detail: "/usr/local/bin/xray",
          status: "removable",
          reason: "Xray-core is still running after its parent exited and no running client owns it.",
        },
        {
          kind: "system-proxy",
          target: "127.0.0.1:10809",
          detail: "http://127.0.0.1:10809",
          status: "removable",
          reason: "The operating system proxy points to 127.0.0.1:10809, where nothing is listening.",
        },
        {
          kind: "tunnel-route",
          target: "utun4",
          status: "protected",
          owner: "Throne",
          reason: "The default route uses tunnel interface utun4 while Throne is running; kept.",
        },
        {
          kind: "tunnel-route",
          target: "utun5",
          status: "manual",
          reason: "The default route uses tunnel interface utun5 while ordonnanz is not connected.",
        },
      ],
    };
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen initialMap={orphanMap} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Orphan leftovers");
    expect(html).toContain("4 orphan finding(s)");
    expect(html).toContain("Available for cleanup");
    expect(html).toContain("Review cleanup");
    expect(html).toContain("Kept");
    expect(html).toContain("Check manually");
    expect(html).toContain("owner: Throne");
    expect(html).toContain("pid 700");
    expect(html).toContain("Cleanup checks the selected leftovers again");
  });

  it("keeps all network interfaces in a bounded, keyboard-focusable list", () => {
    const many = Array.from({ length: 28 }, (_, index) => ({
      ...map.interfaces[0],
      name: `test-tunnel-${index}`,
    }));
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen initialMap={{ ...map, interfaces: many }} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain('<ul class="routing-interface-list routing-scroll-region" aria-label="Network interfaces" tabindex="0">');
    expect(html).toContain("test-tunnel-27");
    expect(html).toContain('aria-label="Default route entries" tabindex="0"');
    expect(html).toContain('aria-label="Operating system routing table" tabindex="0"');
  });

  it("shows the empty detected-software state when nothing matched", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingSystemScreen initialMap={map} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Other VPN and proxy software");
    expect(html).toContain("No other VPN or proxy software found");
    expect(html).toContain("Review cleanup");
    expect(html).toContain("0 detected");
    expect(html).toContain("read-only");
    expect(html).not.toContain("Possible conflicts with ordonnanz");
  });
});
