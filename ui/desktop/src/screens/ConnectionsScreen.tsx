import { useEffect, useMemo, useRef, useState } from "react";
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
import { Badge, Button, EmptyState, ErrorBanner, KeyValue, Panel, SelectField, TextField } from "../components/ui";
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
  return (
    <div className="log-table-wrap">
      <table className="log-table connections-table connections-table--flows">
        <caption className="ui-visually-hidden">
          {includeReason ? "Recent closed and blocked flows" : "Live connections (active flows)"}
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
            <th scope="col">Traffic</th>
            <th scope="col">Age</th>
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
                <td dir="ltr">
                  <span className="connection-flow-bytes">
                    {"↑ "}{formatBytes(connection.bytes_up)}{" · ↓ "}{formatBytes(connection.bytes_down)}
                  </span>
                </td>
                <td dir="ltr">{formatDuration(flowAgeSeconds(connection, nowSeconds))}</td>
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
  return (
    <div className="log-table-wrap">
      <table className="log-table connections-table connections-table--apps">
        <caption className="ui-visually-hidden">Applications this session</caption>
        <thead>
          <tr>
            <th scope="col">Application</th>
            <th scope="col">Executable / PID</th>
            <th scope="col">Attribution</th>
            <th scope="col">Active flows</th>
            <th scope="col">Session flows</th>
            <th scope="col">Uploaded (session)</th>
            <th scope="col">Downloaded (session)</th>
          </tr>
        </thead>
        <tbody>
          {apps.map((entry, index) => {
            const app = entry.app ?? null;
            return (
              <tr key={(app?.name ?? "unknown") + "-" + String(index)}>
                <td>
                  <div className="connection-flow-app">
                    <strong>
                      <TruncatedText text={appDisplayName(app)} maxChars={30} />
                    </strong>
                    {app?.name ? null : (
                      <span className="connection-flow-meta" dir="auto">No proven process identity</span>
                    )}
                  </div>
                </td>
                <td className="ui-code" dir="ltr">
                  <div className="connection-flow-app">
                    {app?.executable_path ? (
                      <TruncatedText text={app.executable_path} maxChars={48} dir="ltr" />
                    ) : (
                      <span className="connection-flow-meta" dir="auto">Path unavailable</span>
                    )}
                    {(app?.pid || app?.bundle_id) ? (
                      <span className="connection-flow-meta" dir="ltr">
                        {app?.pid ? "PID " + String(app.pid) : ""}
                        {app?.pid && app?.bundle_id ? " · " : ""}
                        {app?.bundle_id ?? ""}
                      </span>
                    ) : null}
                  </div>
                </td>
                <td>
                  <div className="connection-flow-app">
                    <Badge tone={attributionStatusTone(entry.attribution)}>
                      {attributionStatusLabel(entry.attribution)}
                    </Badge>
                    <span className="connection-flow-meta" dir="auto">
                      {attributionExplanation(entry.attribution)}
                    </span>
                  </div>
                </td>
                <td dir="ltr">{formatNumber(entry.active_flows)}</td>
                <td dir="ltr">{formatNumber(entry.session_flows)}</td>
                <td dir="ltr">{formatBytes(entry.bytes_up)}</td>
                <td dir="ltr">{formatBytes(entry.bytes_down)}</td>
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

  if (loading) {
    return <Panel title={t("nav.connections")}><p role="status">Loading traffic and connections…</p></Panel>;
  }

  return (
    <div className="connections-screen">
      {error && <ErrorBanner message={(stale ? "Data may be stale: " : "") + error} />}
      <Panel
        title={t("nav.connections")}
        shortcut="connections.main"
        description={<span dir="auto">Live flows, outcome counts, per-app usage and traffic reported by the daemon.</span>}
        actions={
          <>
            <Button shortcut="connections.refresh" onClick={() => { void refresh().catch((failure) => setError(describeFailure(failure))); }}>
              {t("common.refresh")}
            </Button>
            <Button
              shortcut="connections.pause"
              variant={paused ? "primary" : "secondary"}
              aria-pressed={paused}
              onClick={() => setPaused((value) => !value)}
            >
              {paused ? "Resume" : "Pause"}
            </Button>
          </>
        }
      >
        <p className="connections-scope-note" role="note" dir="auto">
          <strong>What these numbers mean:</strong> active counts and rates are live right now.
          Session counts and bytes reset when a new connection session starts. Lifetime totals
          persist across sessions. Blocked attempts are rejected before any data is forwarded, so
          their bytes stay zero. App attribution is best-effort: when the operating system cannot
          prove which process owns a socket, the row stays <strong>Unknown app</strong> instead of
          guessing.
        </p>
        {paused && (
          <p className="ui-field__hint connections-paused-note" role="status" dir="auto">
            Updates paused; totals are frozen until resumed or refreshed.
          </p>
        )}
        <div className="connections-content">
          <Panel
            title="Outcome summary"
            shortcut="connections.outcomes"
            description={<span dir="auto">Live active counts and session totals split by routing decision.</span>}
          >
            {!summary && (
              <p className="ui-field__hint" role="status" dir="auto">
                This daemon build does not report session outcome summaries; active counts are derived from the live flow list.
              </p>
            )}
            <table className="connections-outcomes">
              <caption className="ui-visually-hidden">Routing outcomes</caption>
              <thead>
                <tr>
                  <th scope="col">Decision</th>
                  <th scope="col">Active now</th>
                  <th scope="col">Session flows</th>
                  <th scope="col">Session bytes</th>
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
                        {label}
                        <span className="connections-outcomes__note" dir="auto">{explanation}</span>
                      </th>
                      <td><bdi>{formatNumber(activeCounts[key])}</bdi></td>
                      <td>
                        {sessionCount === null ? "Not reported" : <bdi>{formatNumber(sessionCount)}</bdi>}
                      </td>
                      <td>
                        {key === "pending" ? "Included in Unknown" : bytes === null ? "Not reported" : (
                          <span className="connections-outcomes__bytes" dir="ltr">
                            <span><span className="ui-visually-hidden">Uploaded </span><span aria-hidden="true">↑ </span>{formatBytes(bytes.up)}</span>
                            <span><span className="ui-visually-hidden">Downloaded </span><span aria-hidden="true">↓ </span>{formatBytes(bytes.down)}</span>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </Panel>

          <div className="connections-metrics">
            <Panel
              title="Traffic"
              shortcut="connections.traffic"
              description={<span dir="auto">Live rates plus session-scoped and lifetime byte totals.</span>}
              tone="raised"
            >
              <dl className="connection-metrics__grid">
                <KeyValue label="Uploaded (session)">
                  <span dir="ltr">{formatBytes(traffic?.session_bytes_up ?? 0)}</span>
                </KeyValue>
                <KeyValue label="Downloaded (session)">
                  <span dir="ltr">{formatBytes(traffic?.session_bytes_down ?? 0)}</span>
                </KeyValue>
                <KeyValue label="Lifetime uploaded">
                  <span dir="ltr">{formatBytes(usage?.lifetime_bytes_up ?? traffic?.bytes_up ?? 0)}</span>
                </KeyValue>
                <KeyValue label="Lifetime downloaded">
                  <span dir="ltr">{formatBytes(usage?.lifetime_bytes_down ?? traffic?.bytes_down ?? 0)}</span>
                </KeyValue>
                <KeyValue label="Up rate (live)">
                  <span dir="ltr">{formatBytes(rates.upBps)}/s</span>
                </KeyValue>
                <KeyValue label="Down rate (live)">
                  <span dir="ltr">{formatBytes(rates.downBps)}/s</span>
                </KeyValue>
                <KeyValue label="Active flows (live)">
                  <span dir="ltr">{formatNumber(activeFlowCount)}</span>
                </KeyValue>
                <KeyValue label="Runtime generation">
                  <span dir="ltr">{formatNumber(generation)}</span>
                </KeyValue>
              </dl>
            </Panel>
            <Panel
              title="Monthly usage"
              shortcut="connections.monthly"
              description={<span dir="auto">Traffic consumed per UTC calendar month and the profile/config that carried it.</span>}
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
                  description="Connect a profile and route traffic to start recording monthly usage by configuration."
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
                      <table className="log-table">
                        <caption className="ui-visually-hidden">Traffic usage by profile for the selected month</caption>
                        <thead>
                          <tr>
                            <th scope="col">Profile / config</th>
                            <th scope="col">Uploaded</th>
                            <th scope="col">Downloaded</th>
                            <th scope="col">Total</th>
                          </tr>
                        </thead>
                        <tbody>
                          {activeMonth.profiles.map((entry) => (
                            <tr key={entry.profile}>
                              <td dir="ltr">
                                <TruncatedText text={entry.profile} maxChars={48} dir="ltr" />
                              </td>
                              <td dir="ltr">{formatBytes(entry.bytes_up)}</td>
                              <td dir="ltr">{formatBytes(entry.bytes_down)}</td>
                              <td dir="ltr">{formatBytes(entry.bytes_up + entry.bytes_down)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <EmptyState
                      title="No profile usage recorded for this month"
                      description="Traffic recorded this month was not attributed to a profile."
                    />
                  )}
                </>
              )}
            </Panel>
          </div>

          <Panel
            title="Applications this session"
            shortcut="connections.apps"
            description={<span dir="auto">Best-effort app identity and session traffic per app, highest usage first.</span>}
            tone="raised"
          >
            {!hasAppsField ? (
              <EmptyState
                title="Per-app usage is not reported by this daemon"
                description="Update the daemon to see bounded per-app session usage and attribution states."
              />
            ) : apps && apps.length > 0 ? (
              <AppUsageTable apps={apps} />
            ) : (
              <EmptyState
                title="No per-app usage yet"
                description="Connect a profile and route traffic to see which apps are sending and receiving data. Unidentified sockets stay Unknown app."
              />
            )}
          </Panel>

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
              placeholder="tcp, direct, IP/CIDR, domain, app, outbound, rule or close reason"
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
            description={<span dir="auto">Open flows right now with live byte counters and the decision already made.</span>}
            tone="raised"
          >
            {connections.length === 0 ? (
              <EmptyState
                title="No active connections"
                description="Connect a profile and route traffic through the daemon to see flows here."
              />
            ) : visible.length === 0 ? (
              <EmptyState
                title="No connections match the filter"
                description={<span dir="auto">Active filters: {filterDescription}. Clear the filter or reset to see all active flows.</span>}
                action={<Button size="sm" onClick={resetFilters}>Reset filters</Button>}
              />
            ) : (
              <>
                <p className="connections-match-count" role="status">
                  Showing {formatNumber(visible.length)} of {formatNumber(connections.length)} active flows.
                </p>
                <FlowRows flows={visible} nowSeconds={nowSeconds} includeReason={false} />
              </>
            )}
          </Panel>

          <Panel
            title="Recent closed and blocked flows"
            shortcut="connections.recent"
            description={<span dir="auto">Bounded recent history in close order, including zero-byte blocked attempts.</span>}
            tone="raised"
          >
            {!hasRecentField ? (
              <EmptyState
                title="Recent flows are not reported by this daemon"
                description="Update the daemon to see bounded recently closed flows and blocked attempts with close reasons."
              />
            ) : recent.length === 0 ? (
              <EmptyState
                title="No recent closed or blocked flows"
                description="Rejected attempts and recently closed flows appear here after they end."
              />
            ) : visibleRecent.length === 0 ? (
              <EmptyState
                title="No recent flows match the filter"
                description={<span dir="auto">Active filters: {filterDescription}. Clear the filter or reset to see all recent flows.</span>}
                action={<Button size="sm" onClick={resetFilters}>Reset filters</Button>}
              />
            ) : (
              <>
                <p className="connections-match-count" role="status">
                  Showing {formatNumber(visibleRecent.length)} of {formatNumber(recent.length)} recent flows.
                </p>
                <FlowRows flows={visibleRecent} nowSeconds={nowSeconds} includeReason />
              </>
            )}
          </Panel>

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
                            Recent Direct traffic sent and received data for <bdi>{host || destination}</bdi>
                            {host && <span> (<bdi>{destination}</bdi>)</span>} over {transport.toUpperCase()}.
                            {" "}If you choose Direct in Routing Core, limit the rule to this destination and transport.
                          </p>
                        </li>
                      ))}
                    </ul>
                    <p className="ui-field__hint">
                      Direct uses your regular connection outside the VPN. Reachability can vary by destination and network.
                    </p>
                  </>
                ) : (
                  <p>No recent two-way Direct traffic was verified for a recognized torrent app or update destination.</p>
                )}
                {recommendations.torrentDetected && (
                  <p className="ui-field__hint">
                    Some VPN servers block torrent traffic. Some providers allow it only on designated servers.
                    To keep your public IP hidden from peers, use a VPN server that allows peer-to-peer traffic.
                    Peers can see your public IP on Direct.
                  </p>
                )}
              </>
            )}
          </Panel>
        </div>
      </Panel>
    </div>
  );
};
