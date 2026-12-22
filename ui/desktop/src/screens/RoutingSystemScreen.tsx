import { notify } from "../notifications";
import { useEffect, useState } from "react";
import {
  networkApi,
  routingApi,
  statusApi,
  type BalancerStatusResponse,
  type ConnectionView,
  type NetworkMapResponse,
  type NetworkRouteView,
  type ProxyStatusResponse,
  type RoutingConfigResponse,
} from "../daemonApi";
import type { StatusResponse } from "../bridge/types";
import { buildRoutingGraph, type RoutingGraphAction, type RoutingGraphData } from "../routingGraph";
import {
  connectionOutcome,
  filterFlows,
  matchesNetworkMap,
  matchesRoutingRule,
  parseFlowQuery,
} from "../flowSearch";
import { RoutingFlowOverview } from "../routingFlowCanvas";
import { useI18n } from "../i18n";
import {
  Badge,
  Button,
  EmptyState,
  ErrorBanner,
  KeyValue,
  Panel,
  StatusBadge,
  TextField,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { describeFailure } from "./SettingsScreen";
import { BalancerHealthPanel } from "./BalancerHealthPanel";

const PLATFORM_NAMES: Record<string, string> = {
  macos: "macOS",
  linux: "Linux",
  windows: "Windows",
};

export const platformName = (platform: string): string =>
  PLATFORM_NAMES[platform.toLowerCase()] ?? platform;

export const formatMapTime = (generatedAt: number): string => {
  const date = new Date(generatedAt * 1000);
  if (Number.isNaN(date.getTime())) return String(generatedAt);
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
};

export const routeDestination = (route: NetworkRouteView): string =>
  route.destination === "default" ? "default (all traffic)" : route.destination;

export interface RoutingQueryHighlights {
  active: boolean;
  matchedFlows: ConnectionView[];
  matchedRuleIndexes: Set<number>;
  matchedActions: Set<RoutingGraphAction>;
  matchedCapture: Set<"tun" | "local_proxy">;
}

export const buildRoutingQueryHighlights = (
  graph: RoutingGraphData,
  connections: ConnectionView[],
  query: string,
): RoutingQueryHighlights => {
  const tokens = parseFlowQuery(query);
  const matchedFlows = filterFlows(connections, query);
  const matchedRuleIndexes = new Set<number>();
  for (const rule of graph.rules) {
    if (matchesRoutingRule(rule, tokens)) matchedRuleIndexes.add(rule.index);
  }
  const matchedActions = new Set<RoutingGraphAction>();
  for (const token of tokens) {
    if (token.kind === "outcome") {
      matchedActions.add(
        token.value === "direct" ? "bypass" : token.value === "proxy" ? "tunnel" : "block",
      );
    }
  }
  const matchedCapture = new Set<"tun" | "local_proxy">();
  for (const flow of matchedFlows) {
    if (flow.rule !== null && flow.rule !== undefined) matchedRuleIndexes.add(flow.rule);
    const outcome = connectionOutcome(flow);
    if (outcome === "direct") matchedActions.add("bypass");
    else if (outcome === "proxy") matchedActions.add("tunnel");
    else if (outcome === "blocked") matchedActions.add("block");
    if (flow.ingress === "tun" || flow.ingress === "local_proxy") {
      matchedCapture.add(flow.ingress);
    }
  }
  return {
    active: tokens.length > 0,
    matchedFlows,
    matchedRuleIndexes,
    matchedActions,
    matchedCapture,
  };
};

const nodeHighlight = (active: boolean, matched: boolean): string =>
  active ? (matched ? " routing-graph-node--match" : " routing-graph-node--dimmed") : "";

const itemHighlight = (kind: "chip" | "rule", active: boolean, matched: boolean): string =>
  active ? (matched ? " routing-graph-" + kind + "--match" : " routing-graph-" + kind + "--dimmed") : "";

const RouteTable = ({ routes, emptyTitle }: { routes: NetworkRouteView[]; emptyTitle: string }) =>
  routes.length === 0 ? (
    <EmptyState title={emptyTitle} description="Refresh to collect the current routing table again." />
  ) : (
    <div className="log-table-wrap">
      <table className="routing-table">
        <caption className="ui-visually-hidden">Operating system routes</caption>
        <thead>
          <tr>
            <th scope="col">Family</th>
            <th scope="col">Destination</th>
            <th scope="col">Gateway</th>
            <th scope="col">Interface</th>
            <th scope="col">Metric</th>
            <th scope="col">Flags</th>
          </tr>
        </thead>
        <tbody>
          {routes.map((route, index) => (
            <tr key={`${route.family}-${route.destination}-${index}`}>
              <td><Badge tone="info">{route.family}</Badge></td>
              <td dir="ltr"><TruncatedText text={routeDestination(route)} maxChars={44} dir="ltr" /></td>
              <td dir="ltr"><TruncatedText text={route.gateway ?? "—"} maxChars={36} dir="ltr" /></td>
              <td dir="ltr"><TruncatedText text={route.interface ?? "—"} maxChars={24} dir="ltr" /></td>
              <td dir="ltr">{route.metric ?? "—"}</td>
              <td dir="ltr"><TruncatedText text={route.flags.join("") || "—"} maxChars={16} dir="ltr" /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );

export const FlowConnector = () => (
  <div className="routing-graph__connector" aria-hidden="true">
    <svg viewBox="0 0 44 14" focusable="false">
      <path d="M2 7 H36 M30 2 L38 7 L30 12" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  </div>
);

export const RuleMatcherChips = ({
  rules,
  tone,
}: {
  rules: RoutingGraphData["rules"];
  tone: string;
}) => (
  <div className="routing-graph-chips">
    {rules.flatMap((rule) =>
      rule.matchers.map((matcher, index) => (
        <span key={`${rule.index}-${index}-${matcher}`} className={`routing-graph-chip routing-graph-chip--${tone}`} dir="ltr">
          {matcher}
        </span>
      )),
    )}
  </div>
);

export const NetworkFlowGraph = ({
  map,
  graph,
  highlights,
}: {
  map: NetworkMapResponse;
  graph: RoutingGraphData;
  highlights: RoutingQueryHighlights;
}) => (
  <div className="routing-graph" role="group" aria-label="Network data flow overview">
    <div className="routing-graph__stage">
      <article
        className={
          "routing-graph-node" +
          nodeHighlight(
            highlights.active,
            highlights.matchedFlows.length > 0 || highlights.matchedRuleIndexes.size > 0,
          )
        }
      >
        <p className="routing-graph-node__eyebrow">Source</p>
        <h3 className="routing-graph-node__title">Device &amp; apps</h3>
        <p className="ui-field__hint" dir="ltr">{map.hostname} · {platformName(map.platform)}</p>
        <p className="ui-field__hint" dir="ltr">{graph.upInterfaces} of {graph.totalInterfaces} interfaces up</p>
        {graph.defaultInterface && (
          <p className="ui-field__hint" dir="ltr">
            Default route via {graph.defaultGateway ?? "on-link"} dev {graph.defaultInterface}
          </p>
        )}
      </article>
      <article
        className={
          "routing-graph-node" +
          nodeHighlight(highlights.active, highlights.matchedCapture.size > 0)
        }
      >
        <p className="routing-graph-node__eyebrow">Capture</p>
        <h3 className="routing-graph-node__title">Capture layers</h3>
        <ul className="routing-graph-capture">
          <li>
            <Badge tone={graph.tunActive ? "success" : "neutral"}>TUN</Badge>
            <span>{graph.tunActive ? "Active — captures device traffic" : graph.tunConfigured ? "Configured — starts on connect" : "Not enabled in current mode"}</span>
          </li>
          <li>
            <Badge tone={graph.localProxyActive ? "success" : "neutral"}>Local proxy</Badge>
            <span dir="ltr">{graph.localProxyActive ? graph.proxyBind ?? "listening" : graph.localProxyConfigured ? "Configured — starts on connect" : "Not enabled in current mode"}</span>
          </li>
          <li>
            <Badge tone={graph.osProxyActive ? "success" : "neutral"}>OS proxy</Badge>
            <span dir="ltr">{graph.osProxyTargets[0] ?? (graph.osProxyConfigured ? "Configured — not applied" : "Not set")}</span>
          </li>
        </ul>
        {graph.osProxyBypass.length > 0 && (
          <p className="ui-field__hint">OS proxy bypass: {graph.osProxyBypass.join(", ")}</p>
        )}
      </article>
    </div>

    <FlowConnector />

    <div className="routing-graph__stage">
      <article
        className={
          "routing-graph-node routing-graph-node--routing" +
          nodeHighlight(highlights.active, highlights.matchedRuleIndexes.size > 0)
        }
      >
        <p className="routing-graph-node__eyebrow">Decision</p>
        <h3 className="routing-graph-node__title">Routing Core</h3>
        <p className="ui-field__hint">
          {graph.modeLabel} · {graph.active ? "connected" : graph.state}
          {graph.profile ? ` · profile ${graph.profile}` : " · no active profile"}
          {graph.appliedGeneration !== null ? ` · applied gen ${graph.appliedGeneration}` : ""}
        </p>
        {graph.rules.length === 0 ? (
          <p className="ui-field__hint">
            No applied routing rules. Apply a document or bypass list in Routing Core to see rules and bypass lanes here.
          </p>
        ) : (
          <>
            <div className="routing-graph-chips">
              {graph.rules.map((rule) => (
                <span
                  key={rule.index}
                  className={
                    "routing-graph-chip routing-graph-chip--" +
                    rule.action +
                    itemHighlight("chip", highlights.active, highlights.matchedRuleIndexes.has(rule.index))
                  }
                >
                  #{rule.index + 1} {rule.actionLabel}
                </span>
              ))}
            </div>
            <ol className="routing-graph-rules">
              {graph.rules.map((rule) => (
                <li
                  key={rule.index}
                  className={
                    "routing-graph-rule" +
                    itemHighlight("rule", highlights.active, highlights.matchedRuleIndexes.has(rule.index))
                  }
                >
                  <span className="routing-graph-rule__summary ui-field__hint" dir="ltr">
                    <strong>#{rule.index + 1}</strong> {rule.summary}
                  </span>
                </li>
              ))}
            </ol>
          </>
        )}
        <p className="ui-field__hint" dir="ltr">
          Final fallback: <strong>{graph.finalOutbound}</strong>
          {graph.hasAppliedConfig
            ? graph.finalAction === "bypass"
              ? " (direct)"
              : graph.finalAction === "block"
                ? " (reject)"
                : " (tunnel)"
            : ""}
        </p>
      </article>
    </div>

    <FlowConnector />

    <div className="routing-graph__stage routing-graph__outcomes">
      <article
        className={
          "routing-graph-node routing-graph-node--bypass" +
          (graph.bypassRules.length === 0 && graph.finalAction !== "bypass" ? " routing-graph-node--inactive" : "") +
          nodeHighlight(highlights.active, highlights.matchedActions.has("bypass"))
        }
      >
        <p className="routing-graph-node__eyebrow">Bypass lane</p>
        <h3 className="routing-graph-node__title">Direct / bypass</h3>
        <p className="ui-field__hint">
          {graph.bypassRules.length > 0
            ? `${graph.bypassRules.length} direct rule(s) bypass the tunnel`
            : "No direct bypass rules applied"}
        </p>
        {graph.bypassRules.length > 0 && <RuleMatcherChips rules={graph.bypassRules} tone="bypass" />}
        {graph.finalAction === "bypass" && graph.hasAppliedConfig && (
          <p className="ui-field__hint">Final fallback also goes direct.</p>
        )}
        <p className="ui-field__hint" dir="ltr">
          {graph.defaultInterface
            ? `Egress: default via ${graph.defaultGateway ?? "on-link"} dev ${graph.defaultInterface}`
            : "Egress: direct network interface"}
        </p>
      </article>

      <article
        className={
          "routing-graph-node routing-graph-node--tunnel" +
          (graph.tunnelRules.length === 0 && graph.finalAction !== "tunnel" && !graph.profile
            ? " routing-graph-node--inactive"
            : "") +
          nodeHighlight(highlights.active, highlights.matchedActions.has("tunnel"))
        }
      >
        <p className="routing-graph-node__eyebrow">Tunnel lane</p>
        <h3 className="routing-graph-node__title">VLESS tunnel</h3>
        <p className="ui-field__hint">
          {graph.tunnelRules.length > 0
            ? `${graph.tunnelRules.length} rule(s) routed to the tunnel`
            : "No explicit tunnel rule; fallback decides"}
        </p>
        {graph.tunnelRules.length > 0 && <RuleMatcherChips rules={graph.tunnelRules} tone="tunnel" />}
        {graph.profile && (
          <p className="ui-field__hint" dir="ltr">Profile: {graph.profile}</p>
        )}
        {graph.finalAction === "tunnel" && graph.hasAppliedConfig && (
          <p className="ui-field__hint" dir="ltr">Final fallback → {graph.finalOutbound}</p>
        )}
        {!graph.profile && (
          <p className="ui-field__hint">No active profile; tunnel starts on connect.</p>
        )}
      </article>

      {graph.blockRules.length > 0 && (
        <article
          className={
            "routing-graph-node routing-graph-node--block" +
            nodeHighlight(highlights.active, highlights.matchedActions.has("block"))
          }
        >
          <p className="routing-graph-node__eyebrow">Block lane</p>
          <h3 className="routing-graph-node__title">Blocked / reject</h3>
          <p className="ui-field__hint">{graph.blockRules.length} rule(s) reject traffic</p>
          <RuleMatcherChips rules={graph.blockRules} tone="block" />
        </article>
      )}
    </div>
  </div>
);

const DnsFlowRow = ({ graph }: { graph: RoutingGraphData }) => (
  <div className="routing-graph-dns" role="note">
    <span className="routing-graph-dns__eyebrow">DNS path</span>
    <span className="ui-field__hint routing-graph-dns__text">
      Apps → {graph.resolver ? `captured resolver (${graph.resolver})` : "system resolver"}
      {" → "}
      {graph.dnsServers.length > 0 ? graph.dnsServers.slice(0, 4).join(", ") : "no DNS servers reported"}
      {" → follows the routing decision above"}
      {graph.dnsSource ? ` (source: ${graph.dnsSource})` : ""}
    </span>
  </div>
);

const DETECTED_APP_KIND_LABELS: Record<string, string> = {
  "proxy-core": "Proxy core",
  "vpn-client": "VPN client",
  "proxy-panel": "Proxy panel",
};

export const detectedAppKindLabel = (kind: string): string =>
  DETECTED_APP_KIND_LABELS[kind] ?? kind;

export const DetectedSoftwarePanel = ({ map }: { map: NetworkMapResponse }) => {
  const apps = map.detected_apps ?? [];
  const conflicts = map.conflicts ?? [];
  const orphans = map.orphans ?? [];
  const runningCount = apps.filter((app) => app.running).length;
  return (
    <Panel
      title="Other VPN and proxy software"
      shortcut="routing-system.detected"
      description="Software found on this computer by name: running processes, local listening ports and installed apps or services. Detection never stops or changes other software; removable orphan leftovers are cleaned automatically after a safety re-check, and anything owned by a running client app is kept."
      actions={
        <>
          <Badge tone={apps.length > 0 ? "accent" : "neutral"}>{apps.length} detected</Badge>
          {runningCount > 0 && <Badge tone="warning">{runningCount} running</Badge>}
          {orphans.length > 0 && (
            <Badge tone="warning">{orphans.length} orphan finding(s)</Badge>
          )}
        </>
      }
    >
      {apps.length === 0 ? (
        <EmptyState
          title="No other VPN or proxy software found"
          description="No running process, listening port, installed app or service matched the known names. Software that renames its process may not be detected."
        />
      ) : (
        <div className="routing-interfaces">
          {apps.map((app) => (
            <article key={app.id} className="routing-interface">
              <header className="routing-interface__header">
                <div>
                  <strong dir="ltr"><TruncatedText text={app.name} maxChars={40} dir="ltr" /></strong>
                  {app.path && (
                    <p className="ui-field__hint" dir="ltr">
                      <TruncatedText text={app.path} maxChars={72} dir="ltr" />
                    </p>
                  )}
                </div>
                <div className="routing-interface__badges">
                  <StatusBadge status={app.running ? "Running" : "Not running"} tone={app.running ? "warning" : "neutral"} />
                  <Badge>{detectedAppKindLabel(app.kind)}</Badge>
                </div>
              </header>
              <p className="ui-field__hint">
                {app.running
                  ? "A matching process is running now."
                  : "Installed, but no matching process is running right now."}
              </p>
              {app.ports.length > 0 && (
                <p className="ui-field__hint" dir="ltr">
                  Local ports: {app.ports.join(", ")}
                </p>
              )}
              {app.evidence.length > 0 && (
                <ul className="routing-evidence">
                  {app.evidence.map((line, index) => (
                    <li key={index}>
                      <TruncatedText text={line} maxChars={96} />
                    </li>
                  ))}
                </ul>
              )}
            </article>
          ))}
        </div>
      )}
      {conflicts.length > 0 && (
        <div className="routing-conflicts" role="status" aria-label="Possible conflicts with other software">
          <p className="ui-field__hint">
            Possible conflicts with ordonnanz — these are warnings to check; nothing was changed automatically:
          </p>
          <ul className="routing-system-list">
            {conflicts.map((conflict, index) => (
              <li key={`${conflict.code}-${index}`}>
                <Badge tone={conflict.severity === "warning" ? "warning" : "info"}>
                  {conflict.severity === "warning" ? "Warning" : "Note"}
                </Badge>
                <span>{conflict.summary}</span>
                {conflict.detail && (
                  <span className="ui-code" dir="ltr">
                    <TruncatedText text={conflict.detail} maxChars={48} dir="ltr" />
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {orphans.length > 0 && (
        <div className="routing-conflicts" role="status" aria-label="Orphan leftovers">
          <p className="ui-field__hint">
            Orphan leftovers from other VPN or proxy software — removable items are cleaned automatically after a safety re-check; kept and manual items are left for you:
          </p>
          <ul className="routing-system-list">
            {orphans.map((orphan, index) => (
              <li key={`${orphan.kind}-${orphan.target}-${orphan.pid ?? index}`}>
                <Badge
                  tone={
                    orphan.status === "removable"
                      ? "warning"
                      : orphan.status === "protected"
                        ? "success"
                        : "info"
                  }
                >
                  {orphan.status === "removable"
                    ? "Cleaned automatically"
                    : orphan.status === "protected"
                      ? "Kept"
                      : "Check manually"}
                </Badge>
                <span>{orphan.reason}</span>
                <span className="ui-code" dir="ltr">
                  {orphan.owner ? `owner: ${orphan.owner} · ` : ""}
                  {orphan.kind}
                  {orphan.pid ? ` · pid ${orphan.pid}` : ""} · {orphan.target}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="ui-field__hint">
        Beginner tip: this list is information only. If ordonnanz will not connect or traffic does not pass through it,
        disconnect the listed VPN or proxy first, clear its system proxy setting, or free the port it uses. "Running" means
        a matching process was found now; "Not running" means the software is installed but idle. Orphan leftovers are
        pieces a crashed or removed tool left behind: removable ones are cleaned automatically after a safety re-check,
        while processes or settings that belong to a running client app are always kept.
      </p>
    </Panel>
  );
};

export interface RoutingSystemScreenProps {
  initialMap?: NetworkMapResponse;
  initialError?: string;
  initialStatus?: StatusResponse | null;
  initialProxy?: ProxyStatusResponse | null;
  initialRoutingConfig?: RoutingConfigResponse | null;
  initialQuery?: string;
  initialConnections?: ConnectionView[] | null;
  initialBalancerStatus?: BalancerStatusResponse | null;
  onOpenConnections?: (query: string) => void;
}

export const RoutingSystemScreen = ({
  initialMap,
  initialError,
  initialStatus,
  initialProxy,
  initialRoutingConfig,
  initialQuery = "",
  initialConnections,
  initialBalancerStatus,
  onOpenConnections,
}: RoutingSystemScreenProps) => {
  const { t } = useI18n();
  const [map, setMap] = useState<NetworkMapResponse | null>(initialMap ?? null);
  const [status, setStatus] = useState<StatusResponse | null>(initialStatus ?? null);
  const [proxy, setProxy] = useState<ProxyStatusResponse | null>(initialProxy ?? null);
  const [routingConfig, setRoutingConfig] = useState<RoutingConfigResponse | null>(
    initialRoutingConfig ?? null,
  );
  const [loading, setLoading] = useState(!initialMap && !initialError);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(initialError ?? null);
  const [query, setQuery] = useState(initialQuery);
  const [connections, setConnections] = useState<ConnectionView[] | null>(initialConnections ?? null);
  const [connectionsAvailable, setConnectionsAvailable] = useState(
    initialConnections !== undefined && initialConnections !== null,
  );

  const fetchSnapshot = () =>
    Promise.all([
      networkApi.systemMap(),
      statusApi.status().catch(() => null),
      statusApi.proxy().catch(() => null),
      routingApi.currentConfig().catch(() => null),
      networkApi
        .connections()
        .then((response) => response.connections)
        .catch(() => null),
    ]);

  const refresh = () => {
    setBusy(true);
    setError(null);
    fetchSnapshot()
      .then(([mapResponse, nextStatus, nextProxy, nextRouting, nextConnections]) => {
        setMap(mapResponse);
        setStatus(nextStatus);
        setProxy(nextProxy);
        setRoutingConfig(nextRouting);
        setConnections(nextConnections);
        setConnectionsAvailable(nextConnections !== null);
        notify("Network map and flow overview refreshed from the live daemon state.");
      })
      .catch((failure) => setError(describeFailure(failure)))
      .finally(() => {
        setBusy(false);
        setLoading(false);
      });
  };

  useEffect(() => {
    if (initialMap || initialError) return;
    let alive = true;
    fetchSnapshot()
      .then(([mapResponse, nextStatus, nextProxy, nextRouting, nextConnections]) => {
        if (!alive) return;
        setMap(mapResponse);
        setStatus(nextStatus);
        setProxy(nextProxy);
        setRoutingConfig(nextRouting);
        setConnections(nextConnections);
        setConnectionsAvailable(nextConnections !== null);
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => {
      alive = false;
    };
    // Initial snapshot only; manual refresh repeats the same read-only collection.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialMap, initialError]);

  if (loading) {
    return (
      <Panel title="Routing System">
        <p role="status">Loading operating system network map…</p>
      </Panel>
    );
  }

  if (!map) {
    return (
      <div className="routing-system-screen">
        {error && <ErrorBanner message={error} action={<Button size="sm" shortcut="routing-system.retry" onClick={refresh}>Retry</Button>} />}
        <Panel title="Routing System" description="Live read-only map of the operating system network state.">
          <EmptyState
            title="Network map unavailable"
            description="The daemon could not read the operating system networking state. Retry after checking permissions and standard OS tools."
          />
        </Panel>
        <BalancerHealthPanel initialStatus={initialBalancerStatus} />
      </div>
    );
  }

  const activeProxy = [
    map.proxy.http_proxy,
    map.proxy.https_proxy,
    map.proxy.socks_proxy,
    map.proxy.auto_config_url,
  ].filter(Boolean);
  const upInterfaces = map.interfaces.filter((interfaceView) => interfaceView.up).length;
  const detectedApps = map.detected_apps ?? [];
  const detectedRunning = detectedApps.filter((app) => app.running).length;
  const graph = buildRoutingGraph(map, status, proxy, routingConfig);
  const queryTokens = parseFlowQuery(query);
  const queryActive = queryTokens.length > 0;
  const highlights = buildRoutingQueryHighlights(graph, connections ?? [], query);
  const mapMatches = queryActive && matchesNetworkMap(map, queryTokens);
  const matchedFlowCount = highlights.matchedFlows.length;
  const totalFlowCount = connections?.length ?? 0;

  return (
    <div className="routing-system-screen">
      {error && <ErrorBanner message={error} action={<Button size="sm" shortcut="routing-system.retry" onClick={refresh}>Retry</Button>} />}
      <Panel
        title="Network flow overview"
        shortcut="routing-system.overview"
        description="How traffic moves from apps through capture layers and routing rules to bypass/direct or tunneled egress."
        actions={
          <StatusBadge status={graph.active ? "Connected" : graph.state} />
        }
      >
        <div className="routing-query-bar">
          <TextField
            label="Search flows and rules"
            shortcut="routing-system.search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="tcp, direct, IP/CIDR, domain, app, path, outbound, rule, stage or close reason"
          />
          <div className="routing-query-actions">
            {queryActive && (
              <Button size="sm" variant="secondary" shortcut="routing-system.reset-search" onClick={() => setQuery("")}>
                Reset search
              </Button>
            )}
            <Button size="sm" variant="primary" shortcut="routing-system.open-connections" onClick={() => onOpenConnections?.(query.trim())}>
              Open in Connections
            </Button>
          </div>
        </div>
        {queryActive && (
          <div className="routing-query-summary" role="status" dir="auto">
            {connectionsAvailable ? (
              <span>
                Matched {matchedFlowCount} of {totalFlowCount} live flows and{" "}
                {highlights.matchedRuleIndexes.size} of {graph.rules.length} rules. Active filters:{" "}
                <strong>{query.trim()}</strong>
              </span>
            ) : (
              <span>
                Live flow filtering is unavailable while the core is offline; OS map and saved rule
                search still work. Matched {highlights.matchedRuleIndexes.size} of {graph.rules.length}{" "}
                saved rules.
              </span>
            )}
            <span>
              OS map {mapMatches ? "matches" : "does not match"} the current search.
            </span>
          </div>
        )}
        <RoutingFlowOverview map={map} graph={graph} highlights={highlights} />
        <DnsFlowRow graph={graph} />
      </Panel>

      <BalancerHealthPanel initialStatus={initialBalancerStatus} />

      <Panel
        title="Operating system network map"
        shortcut="routing-system.os-map"
        description="Live read-only inventory of interfaces, addresses, routes, DNS and system proxy state."
        actions={
          <>
            <StatusBadge status={platformName(map.platform)} />
            <Button shortcut="routing-system.refresh" loading={busy} onClick={refresh}>{t("common.refresh")}</Button>
          </>
        }
      >
        {queryActive && (
          <p className="routing-map-match" role="status" dir="auto">
            OS map search: {mapMatches ? "entries match the current query." : "no entry matches the current query."}
          </p>
        )}
        <dl className="connection-metrics__grid">
          <KeyValue label="Platform"><span>{platformName(map.platform)}</span></KeyValue>
          <KeyValue label="Hostname"><span dir="ltr">{map.hostname}</span></KeyValue>
          <KeyValue label="Collected"><span dir="ltr">{formatMapTime(map.generated_at)}</span></KeyValue>
          <KeyValue label="Interfaces"><span dir="ltr">{map.interfaces.length} ({upInterfaces} up)</span></KeyValue>
          <KeyValue label="Routes"><span dir="ltr">{map.routes.length}</span></KeyValue>
          <KeyValue label="DNS servers"><span dir="ltr">{map.dns.servers.length}</span></KeyValue>
          <KeyValue label="System proxy"><span>{activeProxy.length > 0 ? "Configured" : "Not configured"}</span></KeyValue>
          <KeyValue label="Other VPN software">
            <span dir="ltr">{detectedApps.length} detected{detectedRunning > 0 ? ` (${detectedRunning} running)` : ""}</span>
          </KeyValue>
        </dl>
        {map.notes.length > 0 && (
          <div className="routing-system-notes" role="note">
            <p className="ui-field__hint">Collector notes (partial data is reported honestly):</p>
            <ul>
              {map.notes.map((note, index) => (
                <li key={index}><TruncatedText text={note} maxChars={120} /></li>
              ))}
            </ul>
          </div>
        )}
      </Panel>

      <DetectedSoftwarePanel map={map} />

      <div className="routing-system-grid">
        <Panel title="Default routes" shortcut="routing-system.default-routes" description="Active default gateways selected by the OS routing table.">
          {map.default_routes.length === 0 ? (
            <p className="ui-field__hint">No default route was reported.</p>
          ) : (
            <ul className="routing-system-list">
              {map.default_routes.map((route, index) => (
                <li key={`${route.family}-${index}`}>
                  <Badge tone="accent">{route.family}</Badge>
                  <span className="ui-code" dir="ltr">
                    <TruncatedText text={route.gateway ?? "on-link"} maxChars={36} dir="ltr" />
                  </span>
                  <span className="ui-field__hint" dir="ltr">
                    via <TruncatedText text={route.interface ?? "unknown"} maxChars={24} dir="ltr" />
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Interfaces and addresses" shortcut="routing-system.interfaces" description="Link state, MTU, hardware address and assigned IPv4/IPv6 addresses.">
          {map.interfaces.length === 0 ? (
            <EmptyState title="No interfaces reported" description="Standard OS network tools did not return interfaces." />
          ) : (
            <div className="routing-interfaces">
              {map.interfaces.map((interfaceView) => (
                <article key={interfaceView.name} className="routing-interface">
                  <header className="routing-interface__header">
                    <div>
                      <strong dir="ltr"><TruncatedText text={interfaceView.name} maxChars={24} dir="ltr" /></strong>
                      {interfaceView.description && (
                        <p className="ui-field__hint"><TruncatedText text={interfaceView.description} maxChars={60} /></p>
                      )}
                    </div>
                    <div className="routing-interface__badges">
                      <StatusBadge status={interfaceView.up ? "up" : "down"} />
                      <Badge>{interfaceView.kind}</Badge>
                    </div>
                  </header>
                  <p className="ui-field__hint" dir="ltr">
                    {interfaceView.mac_address ? `MAC ${interfaceView.mac_address}` : "MAC —"}
                    {" · "}
                    {interfaceView.mtu ? `MTU ${interfaceView.mtu}` : "MTU —"}
                  </p>
                  {interfaceView.addresses.length === 0 ? (
                    <p className="ui-field__hint">No addresses assigned.</p>
                  ) : (
                    <div className="routing-interface__addresses">
                      {interfaceView.addresses.map((address, index) => (
                        <span key={`${address.family}-${address.address}-${index}`} className="ui-code" dir="ltr">
                          {address.address}
                          {address.prefix_len !== undefined && address.prefix_len !== null ? `/${address.prefix_len}` : ""}
                          {address.scope ? ` (${address.scope})` : ""}
                        </span>
                      ))}
                    </div>
                  )}
                </article>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Routing tables" shortcut="routing-system.routes" description="Complete IPv4 and IPv6 route entries reported by the operating system.">
        <RouteTable routes={map.routes} emptyTitle="No routes reported" />
      </Panel>

      <div className="routing-system-grid">
        <Panel title="DNS configuration" shortcut="routing-system.dns" description={`Source: ${map.dns.source || "unknown"}`}>
          {map.dns.servers.length === 0 && map.dns.search_domains.length === 0 ? (
            <p className="ui-field__hint">No DNS servers or search domains were reported.</p>
          ) : (
            <dl className="routing-system-kv">
              <div>
                <dt>Servers</dt>
                <dd>
                  {map.dns.servers.length === 0 ? "—" : map.dns.servers.map((server) => (
                    <span key={server} className="ui-code" dir="ltr">{server}</span>
                  ))}
                </dd>
              </div>
              <div>
                <dt>Search domains</dt>
                <dd>
                  {map.dns.search_domains.length === 0 ? "—" : map.dns.search_domains.map((domain) => (
                    <span key={domain} className="ui-code" dir="ltr">{domain}</span>
                  ))}
                </dd>
              </div>
            </dl>
          )}
        </Panel>

        <Panel title="System proxy" shortcut="routing-system.proxy" description={`Source: ${map.proxy.source || "unknown"}`}>
          {activeProxy.length === 0 && map.proxy.bypass.length === 0 ? (
            <p className="ui-field__hint">No enabled system proxy or bypass entries reported.</p>
          ) : (
            <dl className="routing-system-kv">
              <div><dt>HTTP</dt><dd dir="ltr">{map.proxy.http_proxy ?? "—"}</dd></div>
              <div><dt>HTTPS</dt><dd dir="ltr">{map.proxy.https_proxy ?? "—"}</dd></div>
              <div><dt>SOCKS</dt><dd dir="ltr">{map.proxy.socks_proxy ?? "—"}</dd></div>
              <div><dt>PAC URL</dt><dd dir="ltr">{map.proxy.auto_config_url ?? "—"}</dd></div>
              <div>
                <dt>Bypass</dt>
                <dd>
                  {map.proxy.bypass.length === 0 ? "—" : map.proxy.bypass.map((entry) => (
                    <span key={entry} className="ui-code" dir="ltr">{entry}</span>
                  ))}
                </dd>
              </div>
            </dl>
          )}
        </Panel>
      </div>
    </div>
  );
};
