import { describe, expect, it } from "vitest";
import type { ConnectionView, NetworkMapResponse } from "./daemonApi";
import {
  connectionOutcome,
  describeFlowFilters,
  filterFlows,
  flowFilterTokens,
  matchesFlowConnection,
  matchesNetworkMap,
  matchesRoutingRule,
  parseFlowQuery,
  splitEndpointHost,
} from "./flowSearch";

const base: ConnectionView = {
  id: 1,
  transport: "tcp",
  source: "10.0.0.2:40000",
  destination: "203.0.113.10:443",
  outbound: "proxy",
  rule: 0,
  bytes_up: 10,
  bytes_down: 20,
  started_at: 100,
  decision: "proxy",
  attribution: "resolved",
  ingress: "tun",
  domain: "example.com",
  stage: "domain",
  close_reason: "eof",
  app: {
    name: "ExampleBrowser",
    executable_path: "/Applications/ExampleBrowser.app/Contents/MacOS/ExampleBrowser",
    bundle_id: "org.example.browser",
    pid: 42,
  },
};

const flows: ConnectionView[] = [
  base,
  {
    ...base,
    id: 2,
    transport: "udp",
    source: "10.1.2.3:5353",
    destination: "[2001:db8::5]:53",
    outbound: "direct",
    decision: "direct",
    domain: "dns.example",
    rule: null,
    app: null,
    close_reason: "closed",
    stage: "ip",
  },
  {
    ...base,
    id: 3,
    source: "192.168.1.5:50000",
    destination: "blocked.example:443",
    outbound: "reject",
    decision: "block",
    domain: "blocked.example",
    rule: 2,
    app: null,
    close_reason: "rejected",
    ingress: "local_proxy",
  },
];

const map: NetworkMapResponse = {
  platform: "macos",
  hostname: "test-host",
  generated_at: 1,
  default_routes: [{ family: "ipv4", destination: "default", gateway: "192.168.1.1", interface: "en0", metric: null, flags: [] }],
  interfaces: [
    {
      name: "en0", description: "Wi-Fi", kind: "wireless", up: true, mac_address: "aa:bb:cc:dd:ee:ff", mtu: 1500,
      addresses: [{ family: "ipv4", address: "192.168.1.20", prefix_len: 24, scope: null }],
    },
  ],
  routes: [
    { family: "ipv4", destination: "default", gateway: "192.168.1.1", interface: "en0", metric: null, flags: [] },
    { family: "ipv4", destination: "10.0.0.0/8", gateway: null, interface: "en0", metric: null, flags: [] },
  ],
  dns: { servers: ["1.1.1.1"], search_domains: ["lan"], source: "scutil" },
  proxy: { http_proxy: "http://127.0.0.1:2090", https_proxy: null, socks_proxy: null, auto_config_url: null, bypass: ["*.local"], source: "scutil" },
  detected_apps: [],
  conflicts: [],
  orphans: [],
  notes: ["partial collector note"],
};

describe("shared flow search model", () => {
  it("tokenizes transport, outcome, IP, CIDR and text case-insensitively", () => {
    const tokens = parseFlowQuery("  TCP Direct 10.0.0.2 10.0.0.0/8 ::1 Example ");
    expect(tokens.map((token) => token.kind)).toEqual(["transport", "outcome", "ip", "cidr", "ip", "text"]);
    expect(tokens[0]).toMatchObject({ kind: "transport", value: "tcp" });
    expect(tokens[1]).toMatchObject({ kind: "outcome", value: "direct" });
    expect(tokens[4]).toMatchObject({ kind: "ip", value: "::1" });
    expect(parseFlowQuery("not-an-ip/33 999.1.1.1/24")).toEqual([
      { kind: "text", value: "not-an-ip/33", raw: "not-an-ip/33" },
      { kind: "text", value: "999.1.1.1/24", raw: "999.1.1.1/24" },
    ]);
  });

  it("matches transport, outcome, IP, CIDR, app, path, domain, rule, stage and close reason", () => {
    expect(filterFlows(flows, "tcp").map((flow) => flow.id)).toEqual([1, 3]);
    expect(filterFlows(flows, "udp").map((flow) => flow.id)).toEqual([2]);
    expect(filterFlows(flows, "direct").map((flow) => flow.id)).toEqual([2]);
    expect(filterFlows(flows, "proxy").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "blocked").map((flow) => flow.id)).toEqual([3]);
    expect(filterFlows(flows, "203.0.113.10").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "10.0.0.0/8").map((flow) => flow.id)).toEqual([1, 2]);
    expect(filterFlows(flows, "10.0.0.0/16").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "10.0.0.1/32")).toEqual([]);
    expect(filterFlows(flows, "2001:db8::/32").map((flow) => flow.id)).toEqual([2]);
    expect(filterFlows(flows, "2001:db8::/64").map((flow) => flow.id)).toEqual([2]);
    expect(filterFlows(flows, "example.com").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "ExampleBrowser").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "Contents/MacOS").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "#1").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "stage:domain").map((flow) => flow.id)).toEqual([1, 3]);
    expect(filterFlows(flows, "blocked.example").map((flow) => flow.id)).toEqual([3]);
    expect(filterFlows(flows, "rejected").map((flow) => flow.id)).toEqual([3]);
    expect(filterFlows(flows, "eof").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "tcp proxy example 203.0.113.0/24").map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "tcp udp")).toEqual([]);
    expect(filterFlows(flows, "nomatchtoken")).toEqual([]);
    expect(filterFlows(flows, " ").length).toBe(3);
    expect(matchesFlowConnection(flows[0], parseFlowQuery("TCP"))).toBe(true);
  });

  it("combines quick transport/outcome filters with query tokens and describes active tokens", () => {
    expect(filterFlows(flows, "", { transport: "tcp" }).map((flow) => flow.id)).toEqual([1, 3]);
    expect(filterFlows(flows, "", { outcome: "blocked" }).map((flow) => flow.id)).toEqual([3]);
    expect(filterFlows(flows, "example", { transport: "tcp", outcome: "proxy" }).map((flow) => flow.id)).toEqual([1]);
    expect(filterFlows(flows, "udp", { transport: "tcp" })).toEqual([]);
    expect(flowFilterTokens(" Example ", { transport: "TCP", outcome: "blocked" })).toEqual(["tcp", "blocked", "Example"]);
    expect(describeFlowFilters(" Example ", { outcome: "direct" })).toBe("direct Example");
    expect(connectionOutcome({ ...base, decision: undefined, outbound: "direct" })).toBe("direct");
    expect(connectionOutcome({ ...base, decision: undefined, outbound: "reject" })).toBe("blocked");
  });

  it("splits IPv4 and bracketed IPv6 endpoints and keeps unsupported text intact", () => {
    expect(splitEndpointHost("10.0.0.2:40000")).toBe("10.0.0.2");
    expect(splitEndpointHost("[2001:db8::5]:443")).toBe("2001:db8::5");
    expect(splitEndpointHost("example.com:443")).toBe("example.com");
    expect(splitEndpointHost("2001:db8::5")).toBe("2001:db8::5");
  });

  it("matches routing rules, outcomes, stages and map fields with the same model", () => {
    const rules = [
      { index: 0, outbound: "direct", action: "bypass" as const, summary: "domain_suffix=.local", matchers: ["domain_suffix: .local"] },
      { index: 1, outbound: "reject", action: "block" as const, summary: "domain_suffix=ads.example", matchers: ["domain_suffix: ads.example"] },
      { index: 2, outbound: "proxy", action: "tunnel" as const, summary: "network=tcp", matchers: ["network: tcp"] },
    ];
    expect(rules.filter((rule) => matchesRoutingRule(rule, parseFlowQuery("direct"))).map((rule) => rule.index)).toEqual([0]);
    expect(rules.filter((rule) => matchesRoutingRule(rule, parseFlowQuery("blocked"))).map((rule) => rule.index)).toEqual([1]);
    expect(rules.filter((rule) => matchesRoutingRule(rule, parseFlowQuery("proxy"))).map((rule) => rule.index)).toEqual([2]);
    expect(rules.filter((rule) => matchesRoutingRule(rule, parseFlowQuery("#1"))).map((rule) => rule.index)).toEqual([0]);
    expect(rules.filter((rule) => matchesRoutingRule(rule, parseFlowQuery("ads.example"))).map((rule) => rule.index)).toEqual([1]);
    expect(rules.filter((rule) => matchesRoutingRule(rule, parseFlowQuery("tcp"))).map((rule) => rule.index)).toEqual([2]);
    expect(matchesNetworkMap(map, parseFlowQuery("Wi-Fi"))).toBe(true);
    expect(matchesNetworkMap(map, parseFlowQuery("10.0.0.0/8"))).toBe(true);
    expect(matchesNetworkMap(map, parseFlowQuery("192.168.1.20"))).toBe(true);
    expect(matchesNetworkMap(map, parseFlowQuery("does-not-exist"))).toBe(false);
    expect(matchesNetworkMap(map, parseFlowQuery("tcp"))).toBe(false);
    expect(matchesNetworkMap(map, parseFlowQuery("tcp 1.1.1.1"))).toBe(true);
    expect(matchesNetworkMap(map, parseFlowQuery("direct"))).toBe(false);
  });

  it("includes detected third-party software and conflict warnings in map search", () => {
    const detected: NetworkMapResponse = {
      ...map,
      detected_apps: [
        {
          id: "sing-box",
          name: "sing-box",
          kind: "proxy-core",
          running: true,
          pids: [4242],
          ports: [2080],
          path: "/opt/homebrew/bin/sing-box",
          sources: ["process", "port"],
          evidence: ["running process: /opt/homebrew/bin/sing-box (pid 4242)", "listening on port 2080 (pid 4242)"],
        },
      ],
      conflicts: [
        {
          code: "port-conflict",
          severity: "warning",
          app_id: "sing-box",
          app_name: "sing-box",
          detail: "2080",
          summary: "sing-box is listening on port 2080, the port ordonnanz uses for its local proxy.",
        },
      ],
    };
    expect(matchesNetworkMap(detected, parseFlowQuery("sing-box"))).toBe(true);
    expect(matchesNetworkMap(detected, parseFlowQuery("sing"))).toBe(true);
    expect(matchesNetworkMap(detected, parseFlowQuery("proxy-core"))).toBe(true);
    expect(matchesNetworkMap(detected, parseFlowQuery("port-conflict"))).toBe(true);
    expect(matchesNetworkMap(detected, parseFlowQuery("not-installed-software"))).toBe(false);

    const withOrphans: NetworkMapResponse = {
      ...map,
      orphans: [
        {
          kind: "system-proxy",
          target: "127.0.0.1:10809",
          detail: "http://127.0.0.1:10809",
          status: "removable",
          reason: "The operating system proxy points to 127.0.0.1:10809, where nothing is listening.",
        },
      ],
    };
    expect(matchesNetworkMap(withOrphans, parseFlowQuery("127.0.0.1:10809"))).toBe(true);
    expect(matchesNetworkMap(withOrphans, parseFlowQuery("system-proxy"))).toBe(true);
    expect(matchesNetworkMap(withOrphans, parseFlowQuery("nothing-orphaned"))).toBe(false);
  });
});
