import type { ConnectionView, NetworkMapResponse } from "./daemonApi";
import type { RoutingGraphAction, RoutingGraphData } from "./routingGraph";
import {
  FlowCanvas,
  type FlowCanvasChip,
  type FlowCanvasEdge,
  type FlowCanvasNode,
  type FlowCanvasState,
} from "./components/FlowCanvas";

export interface RoutingFlowHighlights {
  active: boolean;
  matchedFlows: ConnectionView[];
  matchedRuleIndexes: Set<number>;
  matchedActions: Set<RoutingGraphAction>;
  matchedCapture: Set<"tun" | "local_proxy">;
}

const PLATFORM_NAMES: Record<string, string> = {
  macos: "macOS",
  linux: "Linux",
  windows: "Windows",
};

const platformLabel = (platform: string): string =>
  PLATFORM_NAMES[platform.toLowerCase()] ?? platform;

const stateOf = (active: boolean, configured: boolean): FlowCanvasState =>
  active ? "active" : configured ? "configured" : "inactive";

const stateText = (state: FlowCanvasState): string => {
  switch (state) {
    case "active":
      return "active";
    case "configured":
      return "configured";
    case "warning":
      return "warning";
    case "danger":
      return "blocking";
    default:
      return "inactive";
  }
};

const matchOf = (
  highlights: RoutingFlowHighlights,
  matched: boolean,
): "match" | "dimmed" | undefined =>
  !highlights.active ? undefined : matched ? "match" : "dimmed";

export const buildRoutingFlowCanvas = (
  map: NetworkMapResponse,
  graph: RoutingGraphData,
  highlights: RoutingFlowHighlights,
): { nodes: FlowCanvasNode[]; edges: FlowCanvasEdge[] } => {
  const flowMatched = highlights.matchedFlows.length > 0;
  const rulesMatched = highlights.matchedRuleIndexes.size > 0;
  const coreMatched = flowMatched || rulesMatched;
  const osProxyMatched =
    highlights.matchedCapture.has("local_proxy") && graph.osProxyConfigured;
  const networkMatched =
    flowMatched || rulesMatched || highlights.matchedActions.size > 0;

  const appsState: FlowCanvasState =
    graph.active
      ? "active"
      : graph.tunConfigured ||
          graph.localProxyConfigured ||
          graph.osProxyConfigured ||
          graph.hasAppliedConfig
        ? "configured"
        : "inactive";
  const tunState = stateOf(graph.tunActive, graph.tunConfigured);
  const localProxyState = stateOf(graph.localProxyActive, graph.localProxyConfigured);
  const osProxyState = stateOf(graph.osProxyActive, graph.osProxyConfigured);
  const coreState: FlowCanvasState =
    graph.active ? "active" : graph.hasAppliedConfig ? "configured" : "inactive";
  const directActive = graph.bypassRules.length > 0 || graph.finalAction === "bypass";
  const tunnelActive =
    graph.tunnelRules.length > 0 || graph.finalAction === "tunnel" || graph.profile !== null;
  const laneState = (laneActive: boolean): FlowCanvasState =>
    laneActive ? (graph.active ? "active" : "configured") : "inactive";
  const directState = laneState(directActive);
  const tunnelState = laneState(tunnelActive);
  const blockState: FlowCanvasState =
    graph.blockRules.length === 0 ? "inactive" : graph.active ? "danger" : "configured";
  const internetState: FlowCanvasState = graph.defaultInterface ? "configured" : "inactive";
  const directEgress = graph.defaultInterface
    ? "Egress: default via " + (graph.defaultGateway ?? "on-link") + " dev " + graph.defaultInterface
    : "Egress: direct network interface";

  const ruleChips: FlowCanvasChip[] = graph.rules.map((rule) => ({
    label: "#" + String(rule.index + 1) + " " + rule.actionLabel,
    state: rule.action === "bypass" ? "active" : rule.action === "block" ? "danger" : "configured",
    highlight: highlights.active
      ? highlights.matchedRuleIndexes.has(rule.index)
        ? "match"
        : "dimmed"
      : undefined,
  }));

  const nodes: FlowCanvasNode[] = [
    {
      id: "apps",
      eyebrow: "Source",
      title: "Device & apps",
      subtitle: map.hostname + " · " + platformLabel(map.platform),
      details: [
        graph.upInterfaces + " of " + graph.totalInterfaces + " interfaces up",
        graph.defaultInterface
          ? "Default route via " + (graph.defaultGateway ?? "on-link") + " dev " + graph.defaultInterface
          : "No default route reported",
      ],
      x: 20,
      y: 225,
      width: 180,
      height: 190,
      state: appsState,
      stateLabel: graph.active ? "connected" : graph.state,
      highlight: matchOf(highlights, flowMatched || rulesMatched),
    },
    {
      id: "tun",
      eyebrow: "Capture layers",
      title: "TUN",
      subtitle: graph.tunActive
        ? "Active — captures device traffic"
        : graph.tunConfigured
          ? "Configured — starts on connect"
          : "Not enabled in current mode",
      details: [],
      x: 300,
      y: 32,
      width: 210,
      height: 136,
      state: tunState,
      stateLabel: stateText(tunState),
      highlight: matchOf(highlights, highlights.matchedCapture.has("tun")),
    },
    {
      id: "local_proxy",
      eyebrow: "Capture layers",
      title: "Local proxy",
      subtitle: graph.localProxyActive
        ? graph.proxyBind ?? "listening"
        : graph.localProxyConfigured
          ? "Configured — starts on connect"
          : "Not enabled in current mode",
      details: graph.localProxyConfigured ? ["HTTP / SOCKS5 mixed listener"] : [],
      x: 300,
      y: 232,
      width: 210,
      height: 136,
      state: localProxyState,
      stateLabel: stateText(localProxyState),
      highlight: matchOf(highlights, highlights.matchedCapture.has("local_proxy")),
    },
    {
      id: "os_proxy",
      eyebrow: "Capture layers",
      title: "OS proxy",
      subtitle:
        graph.osProxyTargets[0] ??
        (graph.osProxyConfigured ? "Configured — not applied" : "Not set"),
      details: graph.osProxyBypass.length > 0
        ? ["OS proxy bypass: " + graph.osProxyBypass.join(", ")]
        : [],
      x: 300,
      y: 432,
      width: 210,
      height: 136,
      state: osProxyState,
      stateLabel: stateText(osProxyState),
      highlight: matchOf(highlights, osProxyMatched),
    },
    {
      id: "routing_core",
      eyebrow: "Decision",
      title: "Routing Core",
      subtitle: graph.modeLabel + " · " + (graph.active ? "connected" : graph.state),
      details: [
        graph.profile ? "profile " + graph.profile : "no active profile",
        graph.appliedGeneration !== null
          ? "applied gen " + String(graph.appliedGeneration)
          : "no applied generation",
        graph.rules.length === 0
          ? "No applied routing rules. Apply a document or bypass list in Routing Core to see rules here."
          : graph.rules.length + " applied routing rule(s)",
        "Final fallback: " + graph.finalOutbound +
          (graph.hasAppliedConfig
            ? graph.finalAction === "bypass"
              ? " (direct)"
              : graph.finalAction === "block"
                ? " (reject)"
                : " (tunnel)"
            : ""),
      ],
      chips: ruleChips.slice(0, 8),
      x: 610,
      y: 140,
      width: 230,
      height: 350,
      state: coreState,
      stateLabel: graph.active ? "connected" : graph.state,
      highlight: matchOf(highlights, coreMatched),
    },
    {
      id: "direct",
      eyebrow: "Bypass lane",
      title: "Direct / bypass",
      subtitle:
        graph.bypassRules.length > 0
          ? graph.bypassRules.length + " direct rule(s) bypass the tunnel"
          : "No direct bypass rules applied",
      details: [
        graph.finalAction === "bypass" && graph.hasAppliedConfig
          ? "Final fallback also goes direct."
          : "No direct final fallback.",
        directEgress,
      ],
      x: 940,
      y: 18,
      width: 220,
      height: 156,
      state: directState,
      stateLabel: stateText(directState),
      highlight: matchOf(highlights, highlights.matchedActions.has("bypass")),
    },
    {
      id: "tunnel",
      eyebrow: "Tunnel lane",
      title: "VLESS tunnel",
      subtitle:
        graph.tunnelRules.length > 0
          ? graph.tunnelRules.length + " rule(s) routed to the tunnel"
          : "No explicit tunnel rule; fallback decides",
      details: [
        graph.profile ? "Profile: " + graph.profile : "No active profile; tunnel starts on connect.",
        graph.finalAction === "tunnel" && graph.hasAppliedConfig
          ? "Final fallback → " + graph.finalOutbound
          : "Final fallback is not tunnel.",
      ],
      x: 940,
      y: 222,
      width: 220,
      height: 156,
      state: tunnelState,
      stateLabel: stateText(tunnelState),
      highlight: matchOf(highlights, highlights.matchedActions.has("tunnel")),
    },
    {
      id: "blocked",
      eyebrow: "Block lane",
      title: "Blocked / reject",
      subtitle:
        graph.blockRules.length > 0
          ? graph.blockRules.length + " rule(s) reject traffic"
          : "No block rules applied",
      details: graph.blockRules.length > 0
        ? ["Rejected connections are terminal", "Zero forwarded bytes"]
        : ["No rejection rules in the current document"],
      x: 940,
      y: 426,
      width: 220,
      height: 156,
      state: blockState,
      stateLabel: stateText(blockState),
      highlight: matchOf(highlights, highlights.matchedActions.has("block")),
    },
    {
      id: "internet",
      eyebrow: "Network",
      title: "Internet / OS network",
      subtitle: graph.defaultInterface
        ? "Default via " + (graph.defaultGateway ?? "on-link") + " dev " + graph.defaultInterface
        : "No default route interface",
      details: [
        "DNS: " + (graph.dnsServers.length > 0 ? graph.dnsServers.slice(0, 2).join(", ") : "none reported"),
        "System proxy: " + (graph.osProxyTargets[0] ?? "not configured"),
      ],
      x: 1260,
      y: 220,
      width: 235,
      height: 190,
      state: internetState,
      stateLabel: stateText(internetState),
      highlight: matchOf(highlights, networkMatched),
    },
  ];

  const edgeHighlight = (matched: boolean) => matchOf(highlights, matched);
  const captureEdges: FlowCanvasEdge[] = [
    {
      id: "apps-tun",
      from: "apps",
      to: "tun",
      label: "TUN traffic",
      state: tunState,
      highlight: edgeHighlight(highlights.matchedCapture.has("tun")),
    },
    {
      id: "apps-local-proxy",
      from: "apps",
      to: "local_proxy",
      label: "local",
      state: localProxyState,
      highlight: edgeHighlight(highlights.matchedCapture.has("local_proxy")),
    },
    {
      id: "apps-os-proxy",
      from: "apps",
      to: "os_proxy",
      label: "OS proxy",
      state: osProxyState,
      highlight: edgeHighlight(osProxyMatched),
    },
    {
      id: "os-proxy-local-proxy",
      from: "os_proxy",
      to: "local_proxy",
      label: "system proxy",
      state: stateOf(graph.osProxyActive && graph.localProxyActive, graph.osProxyConfigured && graph.localProxyConfigured),
      highlight: edgeHighlight(osProxyMatched),
    },
    {
      id: "tun-routing-core",
      from: "tun",
      to: "routing_core",
      label: "captured",
      state: tunState,
      highlight: edgeHighlight(highlights.matchedCapture.has("tun")),
    },
    {
      id: "local-proxy-routing-core",
      from: "local_proxy",
      to: "routing_core",
      label: "captured",
      state: localProxyState,
      highlight: edgeHighlight(highlights.matchedCapture.has("local_proxy")),
    },
  ];

  const outcomeEdges: FlowCanvasEdge[] = [
    {
      id: "routing-core-direct",
      from: "routing_core",
      to: "direct",
      label: "direct",
      state: directState,
      highlight: edgeHighlight(highlights.matchedActions.has("bypass")),
    },
    {
      id: "routing-core-tunnel",
      from: "routing_core",
      to: "tunnel",
      label: "tunnel",
      state: tunnelState,
      highlight: edgeHighlight(highlights.matchedActions.has("tunnel")),
    },
    {
      id: "routing-core-blocked",
      from: "routing_core",
      to: "blocked",
      label: "reject",
      state: blockState,
      highlight: edgeHighlight(highlights.matchedActions.has("block")),
    },
    {
      id: "direct-internet",
      from: "direct",
      to: "internet",
      label: directActive ? "bypass egress" : "not in path",
      state: directState,
      highlight: edgeHighlight(highlights.matchedActions.has("bypass")),
    },
    {
      id: "tunnel-internet",
      from: "tunnel",
      to: "internet",
      label: tunnelActive ? "tunnel egress" : "not in path",
      state: tunnelState,
      highlight: edgeHighlight(highlights.matchedActions.has("tunnel")),
    },
  ];

  return { nodes, edges: [...captureEdges, ...outcomeEdges] };
};

export const RoutingFlowOverview = ({
  map,
  graph,
  highlights,
}: {
  map: NetworkMapResponse;
  graph: RoutingGraphData;
  highlights: RoutingFlowHighlights;
}) => {
  const { nodes, edges } = buildRoutingFlowCanvas(map, graph, highlights);
  const extraTable = (
    <table>
      <caption>Routing rules and matchers</caption>
      <thead>
        <tr>
          <th scope="col">Rule</th>
          <th scope="col">Action</th>
          <th scope="col">Outbound</th>
          <th scope="col">Summary</th>
          <th scope="col">Matchers</th>
        </tr>
      </thead>
      <tbody>
        {graph.rules.length === 0 ? (
          <tr><td colSpan={5}>No applied routing rules; all unmatched traffic uses the final outbound.</td></tr>
        ) : (
          graph.rules.map((rule) => (
            <tr
              key={rule.index}
              data-rule-index={rule.index}
              data-rule-match={highlights.active && highlights.matchedRuleIndexes.has(rule.index) ? "true" : "false"}
            >
              <td>{"#" + String(rule.index + 1)}</td>
              <td>{rule.actionLabel}</td>
              <td dir="ltr">{rule.outbound}</td>
              <td dir="ltr">{rule.summary}</td>
              <td dir="ltr">{rule.matchers.join(" · ")}</td>
            </tr>
          ))
        )}
      </tbody>
    </table>
  );
  return (
    <FlowCanvas
      nodes={nodes}
      edges={edges}
      ariaLabel="Network data flow overview"
      extraTable={extraTable}
    />
  );
};
