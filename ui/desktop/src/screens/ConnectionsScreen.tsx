import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import {
  networkApi,
  type AppUsageView,
  type ConnectionView,
  type ConnectionsResponse,
  type ConnectionsSummary,
  type FlowAttribution,
  type FlowDecisionCounts,
  type FlowIngress,
  type FlowSessionBytes,
  type TrafficSnapshot,
  type TrafficUsageResponse,
} from "../daemonApi";
import { useI18n } from "../i18n";
import { useDesktopLayout } from "../desktopLayout";
import { DialogPresence, Badge, Button, ContextHelp, Dialog, EmptyState, ErrorBanner, KeyValue, Panel, SelectField, TextField, Toolbar } from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { describeFailure } from "./SettingsScreen";
import { shouldPoll } from "../polling";
import { currentPlatform, type DesktopPlatform } from "../platform";
import { connectionRecommendations } from "../connectionRecommendations";
import {
  describeFlowFilters,
  filterFlows,
  hasActiveFlowFilter,
} from "../flowSearch";

export interface TrafficRates {
  upBps: number;
  downBps: number;
}

export const computeTrafficRates = (
  previous: TrafficSnapshot | null,
  current: TrafficSnapshot,
): TrafficRates => {
  if (!previous) return { upBps: 0, downBps: 0 };
  const elapsed = Math.max(1, current.at - previous.at);
  return {
    upBps: Math.max(0, Math.round((current.bytes_up - previous.bytes_up) / elapsed)),
    downBps: Math.max(0, Math.round((current.bytes_down - previous.bytes_down) / elapsed)),
  };
};

export const filterConnections = (
  connections: ConnectionView[],
  transport: string,
  query: string,
): ConnectionView[] => filterFlows(connections, query, { transport });

export type OutcomeKey = keyof FlowDecisionCounts;

export const OUTCOME_ORDER: OutcomeKey[] = ["direct", "proxy", "blocked", "pending", "unknown"];

interface OutcomeCopy {
  label: string;
  explanation: string;
}

export const OUTCOME_COPY: Record<OutcomeKey, OutcomeCopy> = {
  direct: {
    label: "Direct",
    explanation: "Bypasses the tunnel or proxy outbound and leaves directly.",
  },
  proxy: {
    label: "Proxy",
    explanation: "Routed through the active proxy or tunnel outbound.",
  },
  blocked: {
    label: "Blocked",
    explanation: "Rejected by a routing rule before any data is forwarded, so bytes stay zero.",
  },
  pending: {
    label: "Pending",
    explanation: "Waiting for a routing decision; this attempt is not classified yet.",
  },
  unknown: {
    label: "Unknown",
    explanation: "Ended before a route decision was observed; the daemon never guesses.",
  },
};

export const emptyDecisionCounts = (): FlowDecisionCounts => ({
  direct: 0,
  proxy: 0,
  blocked: 0,
  pending: 0,
  unknown: 0,
});

export const decisionCountsFromFlows = (connections: ConnectionView[]): FlowDecisionCounts => {
  const counts = emptyDecisionCounts();
  for (const connection of connections) {
    switch (connection.decision) {
      case "direct":
        counts.direct += 1;
        break;
      case "proxy":
        counts.proxy += 1;
        break;
      case "block":
        counts.blocked += 1;
        break;
      case "pending":
        counts.pending += 1;
        break;
      default:
        counts.unknown += 1;
        break;
    }
  }
  return counts;
};

const EMPTY_BYTES = { up: 0, down: 0 };

const sessionBytesForOutcome = (
  bytes: FlowSessionBytes | undefined,
  outcome: OutcomeKey,
): { up: number; down: number } | null => {
  if (!bytes) return null;
  if (outcome === "pending") return null;
  if (outcome === "unknown") return bytes.unknown ?? EMPTY_BYTES;
  return bytes[outcome] ?? EMPTY_BYTES;
};

export const appDisplayName = (app: { name?: string | null } | null | undefined): string => {
  const name = app?.name?.trim();
  return name ? name : "Unknown app";
};

export const attributionStatusLabel = (attribution: FlowAttribution | undefined): string => {
  switch (attribution) {
    case "resolved":
      return "Resolved";
    case "pending":
      return "Pending lookup";
    case "unsupported":
      return "Unsupported on this platform";
    default:
      return "Unknown app";
  }
};

export const attributionStatusTone = (
  attribution: FlowAttribution | undefined,
): "success" | "warning" | "neutral" => {
  switch (attribution) {
    case "resolved":
      return "success";
    case "pending":
    case "unsupported":
      return "warning";
    default:
      return "neutral";
  }
};

export const attributionExplanation = (attribution: FlowAttribution | undefined): string => {
  switch (attribution) {
    case "resolved":
      return "Matched from the OS socket and process tables.";
    case "pending":
      return "The daemon is still looking up the owning process.";
    case "unsupported":
      return "This platform does not provide process attribution.";
    default:
      return "No matching socket, hidden process or permission denied; never guessed.";
  }
};

export const ingressLabel = (ingress: FlowIngress | null | undefined): string => {
  switch (ingress) {
    case "tun":
      return "TUN";
    case "local_proxy":
      return "Local proxy";
    default:
      return "Not reported";
  }
};

export const decisionLabel = (connection: ConnectionView): string => {
  switch (connection.decision) {
    case "direct":
      return "Direct";
    case "proxy":
      return "Proxy";
    case "block":
      return "Blocked";
    case "pending":
      return "Pending";
    case "unknown":
      return "Unknown";
    default:
      return "Not reported";
  }
};

export const decisionTone = (
  connection: ConnectionView,
): "success" | "info" | "danger" | "warning" | "neutral" => {
  switch (connection.decision) {
    case "direct":
      return "success";
    case "proxy":
      return "info";
    case "block":
      return "danger";
    case "pending":
      return "warning";
    default:
      return "neutral";
  }
};

export const ruleLabel = (connection: ConnectionView): string => {
  if (connection.rule === null || connection.rule === undefined) return "final rule";
  return "#" + String(connection.rule + 1);
};

export const flowAgeSeconds = (connection: ConnectionView, nowSeconds: number): number => {
  const end = connection.closed_at ?? nowSeconds;
  return Math.max(0, end - connection.started_at);
};

export const closeReasonLabel = (connection: ConnectionView): string => {
  if (connection.close_reason) return connection.close_reason;
  if (connection.decision === "block") return "blocked by policy";
  return "not reported";
};

export interface ConnectionsScreenProps {
  platform?: DesktopPlatform;
  initialTraffic?: TrafficSnapshot;
  initialConnections?: ConnectionsResponse;
  initialUsage?: TrafficUsageResponse;
  initialPaused?: boolean;
  initialError?: string | null;
  initialStale?: boolean;
  initialQuery?: string;
  initialTransport?: string;
  initialOutcome?: string;
}

const FlowRows = ({
  flows,
  nowSeconds,
  includeReason,
}: {
  flows: ConnectionView[];
  nowSeconds: number;
  includeReason: boolean;
}) => {
  const { formatBytes, formatDuration } = useI18n();
  const { layout } = useDesktopLayout();
  const [selected, setSelected] = useState<ConnectionView | null>(null);
  const caption = includeReason ? "Recent closed and blocked flows" : "Live connections (active flows)";
  const flowTraffic = (flow: ConnectionView) =>
    `↑ ${formatBytes(flow.bytes_up)} · ↓ ${formatBytes(flow.bytes_down)}`;
  if (layout === "compact") {
    return (
      <>
        <div className="log-table-wrap">
          <table className="ui-table log-table connections-table--compact">
            <caption className="ui-visually-hidden">{caption}</caption>
            <thead>
              <tr><th scope="col">Destination</th><th scope="col">Route</th><th scope="col" data-align="end">Traffic</th></tr>
            </thead>
            <tbody>
              {flows.map((flow) => (
                <tr key={flow.id}>
                  <td>
                    <button className="connection-flow-link" type="button" aria-haspopup="dialog"
                      aria-label={`Details for flow ${flow.id}: ${flow.domain || flow.destination || "unknown destination"}`}
                      onClick={() => setSelected(flow)}>
                      <bdi>{flow.domain || flow.destination || "Unknown destination"}</bdi>
                    </button>
                    {(flow.app || flow.transport) && (
                      <span className="connection-flow-meta connection-flow-subtitle" dir="auto">
                        {flow.app && <bdi>{appDisplayName(flow.app)}</bdi>}
                        {flow.app && flow.transport && " · "}
                        {flow.transport?.toUpperCase()}
                      </span>
                    )}
                  </td>
                  <td><Badge tone={decisionTone(flow)}>{decisionLabel(flow)}</Badge></td>
                  <td data-align="end"><bdi>{flowTraffic(flow)}</bdi></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <DialogPresence present={selected !== null}>
          {selected && (
            <Dialog open title={`Flow #${selected.id}`} onClose={() => setSelected(null)}>
              <dl className="connections-flow-details">
                <KeyValue label="App"><bdi>{appDisplayName(selected.app)}</bdi></KeyValue>
                <KeyValue label="Attribution">
                  {attributionStatusLabel(selected.attribution ?? (selected.app ? "resolved" : "unknown"))}
                </KeyValue>
                {selected.app?.pid != null && <KeyValue label="PID"><bdi>{selected.app.pid}</bdi></KeyValue>}
                <KeyValue label="Ingress">{ingressLabel(selected.ingress)}</KeyValue>
                <KeyValue label="Transport"><bdi>{selected.transport || "Not reported"}</bdi></KeyValue>
                <KeyValue label="Source"><bdi>{selected.source || "Not reported"}</bdi></KeyValue>
                <KeyValue label="Destination"><bdi>{selected.destination || "Not reported"}</bdi></KeyValue>
                {selected.domain && <KeyValue label="Domain"><bdi>{selected.domain}</bdi></KeyValue>}
                <KeyValue label="Decision">{decisionLabel(selected)}</KeyValue>
                <KeyValue label="Outbound"><bdi>{selected.outbound || "Not reported"}</bdi></KeyValue>
                <KeyValue label="Rule"><bdi>{ruleLabel(selected)}</bdi></KeyValue>
                {selected.stage && <KeyValue label="Stage">{selected.stage}</KeyValue>}
                <KeyValue label="Traffic"><bdi>{flowTraffic(selected)}</bdi></KeyValue>
                <KeyValue label="Age"><bdi>{formatDuration(flowAgeSeconds(selected, nowSeconds))}</bdi></KeyValue>
                {includeReason && <KeyValue label="Close reason">{closeReasonLabel(selected)}</KeyValue>}
              </dl>
            </Dialog>
          )}
        </DialogPresence>
      </>
    );
  }
  return (
    <div className="log-table-wrap">
      <table className="ui-table log-table connections-table connections-table--flows">
        <caption className="ui-visually-hidden">
          {caption}
        </caption>
        <thead>
          <tr>
            <th scope="col">#</th>
            <th scope="col">App</th>
            <th scope="col">Ingress</th>
            <th scope="col">Transport</th>
            <th scope="col">Source</th>
            <th scope="col">Destination / domain</th>
            <th scope="col">Decision / outbound</th>
            <th scope="col">Rule / stage</th>
            <th scope="col" data-align="end">Traffic</th>
            <th scope="col" data-align="end">Age</th>
            {includeReason && <th scope="col">Closed / reason</th>}
          </tr>
        </thead>
        <tbody>
          {flows.map((connection) => {
            const attribution = connection.attribution ?? (connection.app ? "resolved" : "unknown");
            return (
              <tr key={connection.id}>
                <td dir="ltr">{connection.id}</td>
                <td>
                  <div className="connection-flow-app">
                    <strong>
                      <TruncatedText text={appDisplayName(connection.app)} maxChars={28} />
                    </strong>
                    <span className="connection-flow-meta" dir="auto">
                      {attributionStatusLabel(attribution)}
                    </span>
                    {connection.app?.pid ? (
                      <span className="connection-flow-meta" dir="ltr">
                        PID {connection.app.pid}
                      </span>
                    ) : null}
                  </div>
                </td>
                <td>
                  <Badge tone={connection.ingress === "tun" ? "accent" : connection.ingress === "local_proxy" ? "info" : "neutral"}>
                    {ingressLabel(connection.ingress)}
                  </Badge>
                </td>
                <td><Badge tone="info">{connection.transport || "not reported"}</Badge></td>
                <td className="ui-code" dir="ltr">
                  <TruncatedText text={connection.source || "not reported"} maxChars={30} dir="ltr" />
                </td>
                <td className="ui-code" dir="ltr">
                  <div className="connection-flow-destination">
                    <TruncatedText text={connection.destination || "not reported"} maxChars={42} dir="ltr" />
                    {connection.domain ? (
                      <span className="connection-flow-meta" dir="ltr">
                        Domain: <TruncatedText text={connection.domain} maxChars={40} dir="ltr" />
                      </span>
                    ) : null}
                  </div>
                </td>
                <td>
                  <div className="connection-flow-decision">
                    <Badge tone={decisionTone(connection)}>{decisionLabel(connection)}</Badge>
                    <span className="ui-code" dir="ltr">
                      <TruncatedText text={connection.outbound || "not reported"} maxChars={30} dir="ltr" />
                    </span>
                  </div>
                </td>
                <td>
                  <div className="connection-flow-decision">
                    <strong dir="ltr">{ruleLabel(connection)}</strong>
                    {connection.stage ? (
                      <span className="connection-flow-meta" dir="auto">stage: {connection.stage}</span>
                    ) : null}
                  </div>
                </td>
                <td dir="ltr" data-align="end">
                  <span className="connection-flow-bytes">
                    {flowTraffic(connection)}
                  </span>
                </td>
                <td dir="ltr" data-align="end">{formatDuration(flowAgeSeconds(connection, nowSeconds))}</td>
                {includeReason && (
                  <td>
                    <span className="connection-flow-meta" dir="auto">{closeReasonLabel(connection)}</span>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};

const AppUsageTable = ({ apps }: { apps: AppUsageView[] }) => {
  const { formatBytes, formatNumber } = useI18n();
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  return (
    <div className="log-table-wrap">
      <table className={`ui-table log-table connections-table ${compact ? "connections-table--compact" : "connections-table--apps"}`}>
        <caption className="ui-visually-hidden">Applications this session</caption>
        <thead>
          <tr>
            <th scope="col">Application</th>
            {compact ? <>
              <th scope="col" data-align="end">Active / session</th>
              <th scope="col" data-align="end">Traffic</th>
            </> : <>
              <th scope="col">Executable / PID</th>
              <th scope="col">Attribution</th>
              <th scope="col" data-align="end">Active flows</th>
              <th scope="col" data-align="end">Session flows</th>
              <th scope="col" data-align="end">Uploaded (session)</th>
              <th scope="col" data-align="end">Downloaded (session)</th>
            </>}
          </tr>
        </thead>
        <tbody>
          {apps.map((entry, index) => {
            const app = entry.app ?? null;
            const name = appDisplayName(app);
            const executable = (
              <div className="connection-flow-app">
                {app?.executable_path ? (
                  <TruncatedText text={app.executable_path} maxChars={48} dir="ltr" />
                ) : <span className="connection-flow-meta" dir="auto">Path unavailable</span>}
                {(app?.pid || app?.bundle_id) ? (
                  <span className="connection-flow-meta" dir="ltr">
                    {app?.pid ? "PID " + String(app.pid) : ""}
                    {app?.pid && app?.bundle_id ? " · " : ""}
                    {app?.bundle_id ?? ""}
                  </span>
                ) : null}
              </div>
            );
            const attribution = (
              <div className="connection-flow-app">
                <Badge tone={attributionStatusTone(entry.attribution)}>{attributionStatusLabel(entry.attribution)}</Badge>
                <span className="connection-flow-meta" dir="auto">{attributionExplanation(entry.attribution)}</span>
              </div>
            );
            return (
              <tr key={(app?.name ?? "unknown") + "-" + String(index)}>
                {compact ? <>
                  <td>
                    <div className="ui-help-row">
                      <strong><bdi>{name}</bdi></strong>
                      <ContextHelp label={`About ${name} attribution`}>{executable}{attribution}</ContextHelp>
                    </div>
                  </td>
                  <td data-align="end"><bdi>{formatNumber(entry.active_flows)} / {formatNumber(entry.session_flows)}</bdi></td>
                  <td data-align="end"><bdi>↑ {formatBytes(entry.bytes_up)} · ↓ {formatBytes(entry.bytes_down)}</bdi></td>
                </> : <>
                <td>
                  <div className="connection-flow-app">
                    <strong>
                      <TruncatedText text={name} maxChars={30} />
                    </strong>
                    {app?.name ? null : (
                      <span className="connection-flow-meta" dir="auto">No proven process identity</span>
                    )}
                  </div>
                </td>
                <td className="ui-code" dir="ltr">{executable}</td>
                <td>{attribution}</td>
                <td dir="ltr" data-align="end">{formatNumber(entry.active_flows)}</td>
                <td dir="ltr" data-align="end">{formatNumber(entry.session_flows)}</td>
                <td dir="ltr" data-align="end">{formatBytes(entry.bytes_up)}</td>
                <td dir="ltr" data-align="end">{formatBytes(entry.bytes_down)}</td>
                </>}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};

export const ConnectionsScreen = ({
  platform = currentPlatform(),
  initialTraffic,
  initialConnections,
  initialUsage,
  initialPaused = false,
  initialError = null,
  initialStale = false,
  initialQuery = "",
  initialTransport = "all",
  initialOutcome = "all",
}: ConnectionsScreenProps) => {
  const { t, formatBytes, formatNumber } = useI18n();
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const [traffic, setTraffic] = useState<TrafficSnapshot | null>(initialTraffic ?? null);
  const [connectionsResponse, setConnectionsResponse] = useState<ConnectionsResponse | null>(
    initialConnections ?? null,
  );
  const [usage, setUsage] = useState<TrafficUsageResponse | null>(initialUsage ?? null);
  const [monthChoice, setMonthChoice] = useState(initialUsage?.current_month ?? "");
  const [rates, setRates] = useState<TrafficRates>({ upBps: 0, downBps: 0 });
  const [stale, setStale] = useState(initialStale);
  const [error, setError] = useState<string | null>(initialError);
  const [paused, setPaused] = useState(initialPaused);
  const [transport, setTransport] = useState(initialTransport);
  const [outcome, setOutcome] = useState(initialOutcome);
  const [query, setQuery] = useState(initialQuery);
  const [loading, setLoading] = useState(!initialTraffic && !initialConnections);
  const previous = useRef<TrafficSnapshot | null>(initialTraffic ?? null);

  const refresh = async () => {
    const [nextTraffic, nextConnections, nextUsage] = await Promise.all([
      networkApi.traffic(),
      networkApi.connections(),
      networkApi.trafficUsage().catch(() => null),
    ]);
    const nextRates = computeTrafficRates(previous.current, nextTraffic);
    previous.current = nextTraffic;
    setTraffic(nextTraffic);
    setRates(nextRates);
    setConnectionsResponse(nextConnections);
    if (nextUsage) {
      setUsage(nextUsage);
      setMonthChoice((current) =>
        current && nextUsage.months.some((month) => month.month === current)
          ? current
          : nextUsage.current_month || nextUsage.months[0]?.month || "",
      );
    }
    setStale(false);
    setError(null);
  };

  useEffect(() => {
    if (initialTraffic && initialConnections) return;
    let alive = true;
    Promise.all([
      networkApi.traffic(),
      networkApi.connections(),
      networkApi.trafficUsage().catch(() => null),
    ])
      .then(([nextTraffic, nextConnections, nextUsage]) => {
        if (!alive) return;
        previous.current = nextTraffic;
        setTraffic(nextTraffic);
        setConnectionsResponse(nextConnections);
        if (nextUsage) {
          setUsage(nextUsage);
          setMonthChoice(nextUsage.current_month || nextUsage.months[0]?.month || "");
        }
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => { alive = false; };
  }, [initialTraffic, initialConnections]);

  useEffect(() => {
    if (paused || (initialTraffic && initialConnections)) return;
    const timer = setInterval(() => {
      if (!shouldPoll()) return;
      refresh().catch((failure) => {
        setStale(true);
        setError(describeFailure(failure));
      });
    }, 1500);
    return () => clearInterval(timer);
  }, [paused, initialTraffic, initialConnections]);

  const connections = connectionsResponse?.connections ?? [];
  const recent = connectionsResponse?.recent ?? [];
  const summary: ConnectionsSummary | null = connectionsResponse?.summary ?? null;
  const showSessionOutcomes = !compact || summary !== null;
  const apps = connectionsResponse?.apps;
  const generation = connectionsResponse?.generation ?? 0;
  const hasRecentField = Array.isArray(connectionsResponse?.recent);
  const hasAppsField = Array.isArray(connectionsResponse?.apps);

  const filterOptions = useMemo(() => ({ transport, outcome }), [transport, outcome]);
  const filtersActive = hasActiveFlowFilter(query, filterOptions);
  const filterDescription = describeFlowFilters(query, filterOptions);
  const resetFilters = () => {
    setTransport("all");
    setOutcome("all");
    setQuery("");
  };
  const visible = useMemo(
    () => filterFlows(connections, query, { transport, outcome }),
    [connections, transport, outcome, query],
  );
  const visibleRecent = useMemo(
    () => filterFlows(recent, query, { transport, outcome }),
    [recent, transport, outcome, query],
  );
  const fallbackActive = useMemo(() => decisionCountsFromFlows(connections), [connections]);
  const activeCounts = summary?.active ?? fallbackActive;
  const activeFlowCount = connectionsResponse?.total ?? traffic?.active_connections ?? 0;
  const nowSeconds = Math.floor(Date.now() / 1000);
  const recommendations = connectionRecommendations(
    paused || stale || error ? [] : [...connections, ...recent],
    platform,
    nowSeconds,
  );

  const selectedMonth =
    usage?.months.some((month) => month.month === monthChoice)
      ? monthChoice
      : usage?.current_month ?? usage?.months[0]?.month ?? "";
  const activeMonth = usage?.months.find((month) => month.month === selectedMonth) ?? null;
  const trafficRows = [
    { scope: "Session", upLabel: "Uploaded (session)", downLabel: "Downloaded (session)",
      up: formatBytes(traffic?.session_bytes_up ?? 0), down: formatBytes(traffic?.session_bytes_down ?? 0) },
    { scope: "Lifetime", upLabel: "Lifetime uploaded", downLabel: "Lifetime downloaded",
      up: formatBytes(usage?.lifetime_bytes_up ?? traffic?.bytes_up ?? 0),
      down: formatBytes(usage?.lifetime_bytes_down ?? traffic?.bytes_down ?? 0) },
    { scope: "Live rate", upLabel: "Up rate (live)", downLabel: "Down rate (live)",
      up: `${formatBytes(rates.upBps)}/s`, down: `${formatBytes(rates.downBps)}/s` },
  ];

  if (loading) {
    return <Panel title={t("nav.connections")}><p role="status">Loading traffic and connections…</p></Panel>;
  }

  const outcomesPanel = (
    <Panel
      title="Outcome summary"
      shortcut="connections.outcomes"
      guidance={compact && !summary
        ? "Counts are from live flows. This daemon does not report session totals by decision."
        : "Live active counts and session totals split by routing decision."}
    >
      {!compact && !summary && (
        <p className="ui-field__hint" role="status" dir="auto">
          This daemon build does not report session outcome summaries; active counts are derived from the live flow list.
        </p>
      )}
      <table className="ui-table connections-outcomes">
        <caption className="ui-visually-hidden">Routing outcomes</caption>
        <thead>
          <tr>
            <th scope="col">Decision</th>
            <th scope="col" data-align="end">Active now</th>
            {showSessionOutcomes && <>
              <th scope="col" data-align="end">Session flows</th>
              <th scope="col" data-align="end">{compact ? "Session traffic" : "Session bytes"}</th>
            </>}
          </tr>
        </thead>
        <tbody>
          {OUTCOME_ORDER.map((key) => {
            const { label, explanation } = OUTCOME_COPY[key];
            const sessionCount = summary ? summary.session[key] : null;
            const bytes = sessionBytesForOutcome(summary?.session_bytes, key);
            return (
              <tr key={key}>
                <th scope="row">
                  <div className="connections-outcomes__label">
                    <span>{label}</span>
                    <ContextHelp label={`About ${label} traffic`}>
                      <span className="connections-outcomes__note" dir="auto">{explanation}</span>
                    </ContextHelp>
                  </div>
                </th>
                <td data-align="end"><bdi>{formatNumber(activeCounts[key])}</bdi></td>
                {showSessionOutcomes && <><td data-align="end">
                  {sessionCount === null ? "Not reported" : <bdi>{formatNumber(sessionCount)}</bdi>}
                </td>
                <td data-align="end">
                  {key === "pending" ? (compact ? <span aria-label="Included in Unknown">—</span> : "Included in Unknown")
                    : bytes === null ? "Not reported" : (
                    <span className="connections-outcomes__bytes" dir="ltr">
                      <span><span className="ui-visually-hidden">Uploaded </span><span aria-hidden="true">↑ </span>{formatBytes(bytes.up)}</span>
                      <span><span className="ui-visually-hidden">Downloaded </span><span aria-hidden="true">↓ </span>{formatBytes(bytes.down)}</span>
                    </span>
                  )}
                </td></>}
              </tr>
            );
          })}
        </tbody>
      </table>
    </Panel>
  );

  const trafficPanel = (
    <Panel
      title="Traffic"
      shortcut="connections.traffic"
      guidance={compact
        ? `Session totals reset on a new connection. Lifetime totals persist across sessions. Runtime generation: ${formatNumber(generation)}.`
        : "Live rates plus session-scoped and lifetime byte totals."}
      tone="raised"
    >
      {compact ? (
        <table className="ui-table connections-traffic-compact">
          <caption className="ui-visually-hidden">Traffic totals and rates</caption>
          <thead><tr><th scope="col">Scope</th><th scope="col" data-align="end">Sent</th><th scope="col" data-align="end">Received</th></tr></thead>
          <tbody>{trafficRows.map(({ scope, up, down }) => (
            <tr key={scope}>
              <th scope="row">{scope}</th><td data-align="end"><bdi>{up}</bdi></td><td data-align="end"><bdi>{down}</bdi></td>
            </tr>
          ))}</tbody>
        </table>
      ) : <dl className="connection-metrics__grid">
        {trafficRows.map(({ scope, upLabel, downLabel, up, down }) => (
          <Fragment key={scope}>
            <KeyValue label={upLabel}><span dir="ltr">{up}</span></KeyValue>
            <KeyValue label={downLabel}><span dir="ltr">{down}</span></KeyValue>
          </Fragment>
        ))}
        <KeyValue label="Active flows (live)">
          <span dir="ltr">{formatNumber(activeFlowCount)}</span>
        </KeyValue>
        <KeyValue label="Runtime generation">
          <span dir="ltr">{formatNumber(generation)}</span>
        </KeyValue>
      </dl>}
    </Panel>
  );

  const monthlyPanel = (
    <Panel
      title="Monthly usage"
      shortcut="connections.monthly"
      guidance={<span dir="auto">Traffic consumed per UTC calendar month and the profile/config that carried it.</span>}
      actions={
        usage && usage.months.length > 0 ? (
          <SelectField
            label="Month"
            shortcut="connections.month"
            dir="ltr"
            value={selectedMonth}
            onChange={(event) => setMonthChoice(event.target.value)}
          >
            {usage.months.map((month) => (
              <option key={month.month} value={month.month} dir="ltr">
                {month.month + (month.month === usage.current_month ? " (current)" : "")}
              </option>
            ))}
          </SelectField>
        ) : undefined
      }
    >
      {!usage || usage.months.length === 0 ? (
        <EmptyState
          title="No monthly traffic yet"
          description={compact ? undefined : "Connect a profile and route traffic to start recording monthly usage by configuration."}
        />
      ) : (
        <>
          <dl className="connection-metrics__grid">
            <KeyValue label="Month uploaded">
              <span dir="ltr">{formatBytes(activeMonth?.bytes_up ?? 0)}</span>
            </KeyValue>
            <KeyValue label="Month downloaded">
              <span dir="ltr">{formatBytes(activeMonth?.bytes_down ?? 0)}</span>
            </KeyValue>
            <KeyValue label="Month total">
              <span dir="ltr">
                {formatBytes((activeMonth?.bytes_up ?? 0) + (activeMonth?.bytes_down ?? 0))}
              </span>
            </KeyValue>
          </dl>
          {activeMonth && activeMonth.profiles.length > 0 ? (
            <div className="log-table-wrap">
              <table className="ui-table log-table">
                <caption className="ui-visually-hidden">Traffic usage by profile for the selected month</caption>
                <thead>
                  <tr>
                    <th scope="col">Profile / config</th>
                    <th scope="col" data-align="end">Uploaded</th>
                    <th scope="col" data-align="end">Downloaded</th>
                    <th scope="col" data-align="end">Total</th>
                  </tr>
                </thead>
                <tbody>
                  {activeMonth.profiles.map((entry) => (
                    <tr key={entry.profile}>
                      <td dir="ltr">
                        <TruncatedText text={entry.profile} maxChars={48} dir="ltr" />
                      </td>
                      <td dir="ltr" data-align="end">{formatBytes(entry.bytes_up)}</td>
                      <td dir="ltr" data-align="end">{formatBytes(entry.bytes_down)}</td>
                      <td dir="ltr" data-align="end">{formatBytes(entry.bytes_up + entry.bytes_down)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState
              title="No profile usage recorded for this month"
              description={compact ? undefined : "Traffic recorded this month was not attributed to a profile."}
            />
          )}
        </>
      )}
    </Panel>
  );

  const appsPanel = (
    <Panel
      title="Applications this session"
      shortcut="connections.apps"
      guidance={compact && !hasAppsField
        ? "The daemon does not report per-app traffic. Update the daemon to see this breakdown."
        : "Best-effort app identity and session traffic per app, highest usage first."}
      tone="raised"
    >
      {!hasAppsField ? (
        <EmptyState
          title={compact ? "App usage unavailable" : "Per-app usage is not reported by this daemon"}
          description={compact ? undefined : "Update the daemon to see bounded per-app session usage and attribution states."}
        />
      ) : apps && apps.length > 0 ? (
        <AppUsageTable apps={apps} />
      ) : (
        <EmptyState
          title="No per-app usage yet"
          description={compact ? undefined : "Connect a profile and route traffic to see which apps are sending and receiving data. Unidentified sockets stay Unknown app."}
        />
      )}
    </Panel>
  );

  return (
    <div className="connections-screen">
      {error && <ErrorBanner message={(stale ? "Data may be stale: " : "") + error} />}
      <Panel
        title={compact ? undefined : t("nav.connections")}
        className={compact ? "connections-compact-main" : undefined}
        shortcut="connections.main"
        guidance={compact ? undefined : <span dir="auto">
          <strong>What these numbers mean:</strong> active counts and rates are live right now.
          Session counts and bytes reset when a new connection session starts. Lifetime totals
          persist across sessions. Blocked attempts are rejected before any data is forwarded, so
          their bytes stay zero. App attribution is best-effort and stays Unknown app when the
          operating system cannot prove which process owns a socket.
        </span>}
      >
        <Toolbar
          className="connections-update-bar ui-action-surface"
          label="Connection updates"
          actions={<>
            <Button size={compact ? "sm" : "md"} shortcut="connections.refresh"
              onClick={() => { void refresh().catch((failure) => setError(describeFailure(failure))); }}>
              {t("common.refresh")}
            </Button>
            <Button
              size={compact ? "sm" : "md"}
              shortcut="connections.pause"
              variant={paused ? "primary" : "secondary"}
              aria-pressed={paused}
              onClick={() => setPaused((value) => !value)}
            >
              {paused ? "Resume" : "Pause"}
            </Button>
          </>}
        >
          <p className="ui-field__hint connections-update-bar__status" role="status" dir="auto">
            {paused ? "Updates paused; totals are frozen until resumed or refreshed." : "Live updates"}
          </p>
        </Toolbar>
        <div className="connections-content">
          {compact ? (
            <div className="connections-overview">{outcomesPanel}{trafficPanel}</div>
          ) : (
            <>
              {outcomesPanel}
              <div className="connections-metrics">{trafficPanel}{monthlyPanel}</div>
              {appsPanel}
            </>
          )}

          <div className="conn-filters" data-shortcut="connections.filters">
            <SelectField label="Transport" shortcut="connections.transport" value={transport} onChange={(event) => setTransport(event.target.value)}>
              <option value="all">All transports</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </SelectField>
            <SelectField label="Outcome" shortcut="connections.outcome" value={outcome} onChange={(event) => setOutcome(event.target.value)}>
              <option value="all">All outcomes</option>
              <option value="direct">Direct</option>
              <option value="proxy">Proxy</option>
              <option value="blocked">Blocked</option>
            </SelectField>
            <TextField
              label="Search flows"
              shortcut="connections.search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="tcp, domain, app, IP or rule"
            />
          </div>
          {filtersActive && (
            <div className="connections-filter-summary" role="status">
              <span dir="auto">Active filters: <strong>{filterDescription}</strong></span>
              <Button size="sm" variant="secondary" shortcut="connections.reset" onClick={resetFilters}>Reset filters</Button>
            </div>
          )}

          <Panel
            title="Active flows"
            shortcut="connections.active"
            guidance={<span dir="auto">Open flows right now with live byte counters and the decision already made.</span>}
            actions={compact && activeFlowCount > 0 ? <Badge>{formatNumber(activeFlowCount)} active</Badge> : undefined}
            tone="raised"
          >
            {connections.length === 0 ? (
              <EmptyState
                title="No active connections"
                description={compact ? undefined : "Connect a profile and route traffic through the daemon to see flows here."}
              />
            ) : visible.length === 0 ? (
              <EmptyState
                title="No connections match the filter"
                description={compact ? undefined : <span dir="auto">Active filters: {filterDescription}. Clear the filter or reset to see all active flows.</span>}
                action={<Button size="sm" onClick={resetFilters}>Reset filters</Button>}
              />
            ) : (
              <>
                {(!compact || visible.length !== connections.length) && <p className="connections-match-count" role="status">
                  Showing {formatNumber(visible.length)} of {formatNumber(connections.length)} active flows.
                </p>}
                <FlowRows flows={visible} nowSeconds={nowSeconds} includeReason={false} />
              </>
            )}
          </Panel>

          <Panel
            title="Recent closed and blocked flows"
            shortcut="connections.recent"
            guidance={<span dir="auto">Bounded recent history in close order, including zero-byte blocked attempts.</span>}
            tone="raised"
          >
            {!hasRecentField ? (
              <EmptyState
                title={compact ? "Recent flows unavailable" : "Recent flows are not reported by this daemon"}
                description={compact ? undefined : "Update the daemon to see bounded recently closed flows and blocked attempts with close reasons."}
              />
            ) : recent.length === 0 ? (
              <EmptyState
                title="No recent closed or blocked flows"
                description={compact ? undefined : "Rejected attempts and recently closed flows appear here after they end."}
              />
            ) : visibleRecent.length === 0 ? (
              <EmptyState
                title="No recent flows match the filter"
                description={compact ? undefined : <span dir="auto">Active filters: {filterDescription}. Clear the filter or reset to see all recent flows.</span>}
                action={<Button size="sm" onClick={resetFilters}>Reset filters</Button>}
              />
            ) : (
              <>
                {(!compact || visibleRecent.length !== recent.length) && <p className="connections-match-count" role="status">
                  Showing {formatNumber(visibleRecent.length)} of {formatNumber(recent.length)} recent flows.
                </p>}
                <FlowRows flows={visibleRecent} nowSeconds={nowSeconds} includeReason />
              </>
            )}
          </Panel>

          {compact && <div className="connections-metrics">{monthlyPanel}{appsPanel}</div>}
          {(!compact || recommendations.verified.length > 0 || recommendations.torrentDetected) && (
          <Panel title="Recommendations" tone="raised">
            {paused || stale || error ? (
              <p>{paused ? "Resume" : "Refresh"} Connections to check for recent Direct traffic.</p>
            ) : (
              <>
                {recommendations.verified.length > 0 ? (
                  <>
                    <ul className="connection-recommendations">
                      {recommendations.verified.map(({ service, host, destination, transport }) => (
                        <li key={service}>
                          <strong>{service}</strong>
                          <p>
                            {compact ? <>Direct verified for <bdi>{host || destination}</bdi> · {transport.toUpperCase()}.</> : <>
                              Recent Direct traffic sent and received data for <bdi>{host || destination}</bdi>
                              {host && <span> (<bdi>{destination}</bdi>)</span>} over {transport.toUpperCase()}.
                              {" "}If you choose Direct in Routing Core, limit the rule to this destination and transport.
                            </>}
                          </p>
                        </li>
                      ))}
                    </ul>
                    <p className="ui-field__hint">
                      {compact ? "Direct routes outside the VPN. Limit rules to the verified destination and transport."
                        : "Direct uses your regular connection outside the VPN. Reachability can vary by destination and network."}
                    </p>
                  </>
                ) : !compact && (
                  <p>No recent two-way Direct traffic was verified for a recognized torrent app or update destination.</p>
                )}
                {recommendations.torrentDetected && (
                  <p className="ui-field__hint">
                    {compact ? "Peers can see your public IP on Direct. Use a VPN server that allows peer-to-peer traffic."
                      : "Some VPN servers block torrent traffic. Some providers allow it only on designated servers. To keep your public IP hidden from peers, use a VPN server that allows peer-to-peer traffic. Peers can see your public IP on Direct."}
                  </p>
                )}
              </>
            )}
          </Panel>
          )}
        </div>
      </Panel>
    </div>
  );
};
