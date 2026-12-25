import { createBackgroundTests } from "../backgroundTests";
import { notify } from "../notifications";
import { useEffect, useId, useMemo, useState } from "react";
import {
  networkApi,
  type DnsProbeResponse,
  type DnsQueryResponse,
  type DnsStatusResponse,
} from "../daemonApi";
import { useI18n } from "../i18n";
import { useDesktopLayout } from "../desktopLayout";
import {
  Badge,
  Button,
  EmptyState,
  ErrorBanner,
  KeyValue,
  Panel,
  SelectField,
  StatusBadge,
  TextAreaField,
  TextField,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { describeFailure } from "./SettingsScreen";
import { DnsResolverChoices, findResolverOption } from "./DnsResolverChoices";

const dnsRecordTypes = [
  { value: "A", version: "IPv4" },
  { value: "AAAA", version: "IPv6" },
] as const;

export interface ResolverCatalogEntry {
  id: string;
  role: string;
  operator: string;
  country_iso: string | null;
  asn: number | null;
  protocols: string[];
  score?: number;
}

export interface DnsSiteOutcome {
  name: string;
  qtype: "A" | "AAAA";
  result?: DnsQueryResponse;
  error?: string;
}

const siteTests = createBackgroundTests<{ names: string[]; qtype: DnsSiteOutcome["qtype"] }, DnsSiteOutcome[]>(1);
const resolverTests = createBackgroundTests<number, DnsProbeResponse>(4);

const runResolverTest = (generation: number) => resolverTests.run(String(generation), generation, async () => {
  const result = await networkApi.dnsProbe();
  const current = await networkApi.dnsStatus();
  if (current.generation !== generation) {
    throw new Error("The DNS configuration changed during the check. Check the public resolvers again.");
  }
  return result;
});

export const filterCatalog = (
  entries: ResolverCatalogEntry[],
  role: string,
  country: string,
  query: string,
): ResolverCatalogEntry[] => {
  const needle = query.trim().toLowerCase();
  const countryNeedle = country.trim().toLowerCase();
  return entries.filter((entry) => {
    if (role !== "all" && entry.role !== role) return false;
    if (countryNeedle && (entry.country_iso ?? "").toLowerCase() !== countryNeedle) return false;
    if (!needle) return true;
    return [entry.id, entry.operator, entry.country_iso ?? "", entry.asn?.toString() ?? "", entry.protocols.join(" ")]
      .some((value) => value.toLowerCase().includes(needle));
  });
};

export const validateDnsName = (name: string): string | null => {
  const trimmed = name.trim();
  if (!trimmed) return "Enter a domain name to resolve.";
  if (trimmed.length > 253) return "Domain name must be at most 253 characters.";
  if (/\s/.test(trimmed)) return "Domain name must not contain whitespace.";
  return null;
};

export interface ParsedSiteDomains {
  names: string[];
  error: string | null;
}

export const parseSiteDomains = (input: string): ParsedSiteDomains => {
  const entries = input
    .split(/[\n,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);
  if (entries.length === 0) {
    return { names: [], error: "Enter at least one domain name to test." };
  }
  const names: string[] = [];
  const seen = new Set<string>();
  for (const [index, entry] of entries.entries()) {
    const validation = validateDnsName(entry);
    if (validation) {
      return { names: [], error: `Entry ${index + 1}: ${validation}` };
    }
    const key = entry.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      names.push(entry);
    }
  }
  return { names, error: null };
};

export const describeDnsRoute = (result: DnsQueryResponse): string => {
  if (!result.route_outbound) return "No route decision reported";
  const parts = [result.route_outbound];
  parts.push(result.route_rule === null ? "final fallback" : `rule #${result.route_rule + 1}`);
  if (result.route_stage) parts.push(`${result.route_stage} stage`);
  return parts.join(" · ");
};

export const describeDnsResolver = (result: DnsQueryResponse): string => {
  if (result.server) {
    return result.resolver_address ? `${result.server} · ${result.resolver_address}` : result.server;
  }
  if (result.source === "hosts") return "Local hosts file";
  if (result.source === "fake_ip") return "Local FakeIP pool";
  if (result.source === "cache" || result.source === "cached_stale") return "DNS cache";
  if (result.status === "blocked") return "No resolver contacted";
  return "No resolver reported";
};

export const describeDnsPath = (result: DnsQueryResponse): string => {
  switch (result.resolver_path) {
    case "tunnel":
      return "Remote · VPN tunnel";
    case "local":
      return "Local · physical network";
    case "blocked":
      return "Blocked before resolution";
    default:
      break;
  }
  if (result.source === "hosts") return "Local hosts file";
  if (result.source === "fake_ip") return "Local FakeIP pool";
  if (result.source === "cache" || result.source === "cached_stale") return "Local DNS cache";
  return "Path unavailable";
};

const protocolLabel = (protocol: string): string => {
  switch (protocol) {
    case "doh":
      return "DoH";
    case "dot":
      return "DoT";
    case "udp":
      return "UDP";
    case "system":
      return "System";
    case "auto":
      return "Auto";
    default:
      return protocol;
  }
};

const pathBadgeTone = (path: string): "info" | "success" | "danger" | "neutral" => {
  if (path === "tunnel") return "info";
  if (path === "local") return "success";
  if (path === "blocked") return "danger";
  return "neutral";
};

type ResolverStatus = Required<DnsStatusResponse>;

function supportsResolverChoices(status: DnsStatusResponse | null): status is ResolverStatus {
  return !!status && Array.isArray(status.rules) && Array.isArray(status.resolver_options) &&
    status.resolver_options.some((option) => option.scope === "local") &&
    status.resolver_options.some((option) => option.scope === "remote") &&
    typeof status.local_preference === "string" && typeof status.remote_preference === "string" &&
    status.local_server !== undefined && status.remote_server !== undefined;
}

const findServer = (status: ResolverStatus, tag: string | null) =>
  tag ? status.servers.find((server) => server.tag === tag) : undefined;

const ruleSummary = (rule: ResolverStatus["rules"][number]): string => {
  const matchers = [
    ...rule.domain_suffix.map((suffix) => `suffix ${suffix}`),
    ...rule.domain_keyword.map((keyword) => `keyword ${keyword}`),
  ];
  return matchers.length > 0 ? matchers.join(", ") : "all names";
};

const DnsNetworkMap = ({ status }: { status: ResolverStatus }) => {
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const localOption = findResolverOption(status, "local", status.local_preference);
  const remoteOption = findResolverOption(status, "remote", status.remote_preference);
  const localServer = findServer(status, status.local_server);
  const remoteServer = findServer(status, status.remote_server);
  const localAddress = localServer?.address ?? localOption?.address ?? status.local_preference;
  const remoteAddress = remoteServer?.address ?? remoteOption?.address ?? status.remote_preference;
  const localName = localOption?.label ?? "Custom DNS";
  const remoteName = remoteOption?.label ?? "Custom DNS";
  const remoteProtocol = protocolLabel(remoteOption?.protocol ??
    (status.remote_preference.startsWith("https://") ? "doh" : status.remote_preference.startsWith("tls://") ? "dot" : "udp"));
  const remoteProtocolBadge = <Badge tone={remoteProtocol === "UDP" ? "neutral" : "info"}>{remoteProtocol}</Badge>;

  return (
    <>
      <div className="dns-map" role="group" aria-label="DNS network paths">
        <section className="dns-map-lane" aria-labelledby="dns-map-local-title">
          <header className="dns-map-lane__header">
            <h3 id="dns-map-local-title">Local DNS path</h3>
            {!compact && <p className="ui-field__hint">
              Names routed direct resolve on the physical network without entering the tunnel.
            </p>}
          </header>
          <ol className="dns-map-steps">
            <li className="dns-map-step">
              <span className="dns-map-step__eyebrow">Routing decision</span>
              <strong>{compact ? "Direct" : "Direct rule or direct fallback"}</strong>
              {!compact && <span className="ui-field__hint">The route picks the local resolver for this name.</span>}
            </li>
            <li className="dns-map-step">
              <span className="dns-map-step__eyebrow">Local resolver</span>
              <strong>{localName}</strong>
              {!compact && localServer && (
                <span className="ui-field__hint" dir="ltr">
                  <code>{localServer.tag}</code>
                  {" · "}
                  {localAddress === "local" ? "captured system DNS" : localAddress}
                </span>
              )}
              {!compact && !localServer && (
                <span className="ui-field__hint">
                  {localAddress && localAddress !== "local"
                    ? localAddress
                    : "The selected resolver becomes active on the next connection."}
                </span>
              )}
              {!compact && <Badge tone="success">System or explicit UDP</Badge>}
            </li>
            <li className="dns-map-step">
              <span className="dns-map-step__eyebrow">Network path</span>
              <strong>{compact ? "Outside the VPN" : "Physical interface · outside the tunnel"}</strong>
              {!compact && <span className="ui-field__hint">
                DNS uses the physical network interface selected for direct traffic.
              </span>}
            </li>
          </ol>
        </section>

        <section className="dns-map-lane" aria-labelledby="dns-map-remote-title">
          <header className="dns-map-lane__header">
            <h3 id="dns-map-remote-title">Remote DNS path</h3>
            {!compact && <p className="ui-field__hint">
              Names routed through the proxy resolve through the VPN.
            </p>}
          </header>
          <ol className="dns-map-steps">
            <li className="dns-map-step">
              <span className="dns-map-step__eyebrow">Routing decision</span>
              <strong>{compact ? "Proxy" : "Proxy rule or final fallback"}</strong>
              {!compact && <span className="ui-field__hint">The route picks the remote resolver inside the tunnel.</span>}
            </li>
            <li className="dns-map-step">
              <span className="dns-map-step__eyebrow">Remote resolver</span>
              {compact ? <span className="dns-map-resolver">
                <strong>{remoteName}</strong>{" "}{remoteProtocolBadge}
              </span> : <strong>{remoteName}</strong>}
              {!compact && remoteServer && (
                <span className="ui-field__hint" dir="ltr">
                  <code>{remoteServer.tag}</code>
                  {" · "}
                  {remoteAddress}
                </span>
              )}
              {!compact && !remoteServer && (
                <span className="ui-field__hint">
                  {remoteAddress || "The selected resolver becomes active on the next connection."}
                </span>
              )}
              {!compact && remoteProtocolBadge}
            </li>
            <li className="dns-map-step">
              <span className="dns-map-step__eyebrow">Network path</span>
              <strong>{compact ? "Through the VPN" : "VPN tunnel · remote egress"}</strong>
              {!compact && <span className="ui-field__hint">
                {status.udp_dns_available
                  ? "Remote DNS travels inside the active VPN tunnel to the selected resolver."
                  : "This profile cannot carry UDP DNS, so remote DNS uses DoH or DoT inside the tunnel."}
              </span>}
              {!compact && status.encrypted_dns_fallback && (
                <span className="ui-field__hint">
                  Encrypted public fallbacks remain available if the primary resolver fails.
                </span>
              )}
            </li>
          </ol>
        </section>
      </div>
      <div className="dns-map-footer">
        <p className="dns-map-blocked">
          <StatusBadge status={compact ? "Blocked before DNS" : "Blocked"} tone={compact ? "danger" : undefined} />{" "}
          {!compact && <span className="ui-field__hint">
            Names rejected by the route or DNS policy stop before any resolver is contacted.
          </span>}
        </p>
        {status.rules.length > 0 && (
          <div className="dns-map-rules">
            <h3 className="dns-map-rules__title">Explicit DNS rules</h3>
            <ul className="dns-map-rules__list">
              {status.rules.map((rule, index) => (
                <li key={`${rule.server}-${index}`}>
                  <code dir="ltr">{rule.server}</code>
                  <span className="ui-field__hint"> ← {ruleSummary(rule)}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </>
  );
};

const SiteResult = ({ outcome }: { outcome: DnsSiteOutcome }) => {
  const result = outcome.result;
  return (
    <li className="dns-site-result">
      <div className="dns-site-result__header">
        <StatusBadge status={result?.status ?? "error"} />
        <strong className="ui-code dns-site-result__name" dir="ltr">
          <TruncatedText text={outcome.name} maxChars={80} dir="ltr" />
        </strong>
        <Badge>{outcome.qtype}</Badge>
        {result && (
          <span className="ui-field__hint dns-site-result__latency" dir="ltr">
            {result.latency_ms} ms
          </span>
        )}
      </div>
      {outcome.error ? (
        <p role="alert" className="dns-site-result__error">
          {outcome.error}
        </p>
      ) : result ? (
        <>
          <ol className="dns-route-trail" aria-label={`Resolution path for ${outcome.name}`}>
            <li>
              <span className="dns-route-trail__label">Route</span>
              <span dir="ltr">{describeDnsRoute(result)}</span>
            </li>
            <li>
              <span className="dns-route-trail__label">Resolver</span>
              <span dir="ltr">
                <TruncatedText text={describeDnsResolver(result)} maxChars={96} dir="ltr" />
              </span>
            </li>
            <li>
              <span className="dns-route-trail__label">Path</span>
              <span>
                <Badge tone={pathBadgeTone(result.resolver_path ?? "")}>
                  {describeDnsPath(result)}
                </Badge>
              </span>
            </li>
          </ol>
          {result.answers.length > 0 ? (
            <ul className="dns-answers" aria-label={`Answers for ${outcome.name}`}>
              {result.answers.map((answer) => (
                <li key={answer} className="ui-code" dir="ltr">
                  <TruncatedText text={answer} maxChars={56} dir="ltr" />
                </li>
              ))}
            </ul>
          ) : (
            <p className="ui-field__hint">
              {result.detail ?? "No answer records."}
            </p>
          )}
          <p className="ui-field__hint dns-site-result__meta">
            Source: {result.source ?? "—"} · cache entries: {result.cache_entries}
          </p>
        </>
      ) : null}
    </li>
  );
};

export interface DnsScreenProps {
  active?: boolean;
  initialStatus?: DnsStatusResponse;
  initialCatalog?: ResolverCatalogEntry[];
  initialQuery?: DnsQueryResponse;
  initialProbe?: DnsProbeResponse;
}

export const DnsScreen = ({
  active = true,
  initialStatus,
  initialCatalog = [],
  initialQuery,
  initialProbe,
}: DnsScreenProps) => {
  const { t } = useI18n();
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const recordTypeGroup = useId();
  const [status, setStatus] = useState<DnsStatusResponse | null>(initialStatus ?? null);
  const [catalog] = useState<ResolverCatalogEntry[]>(initialCatalog);
  const siteTest = siteTests.useTests().get("sites");
  const resolverGeneration = status?.generation;
  const resolverTest = resolverTests.useTests().get(String(resolverGeneration));
  const [seedQuery, setSeedQuery] = useState(initialQuery);
  const [seedProbe, setSeedProbe] = useState(initialProbe);
  const initialQueryType = initialQuery?.qtype === "AAAA" ? "AAAA" : "A";
  const [queryText, setQueryText] = useState(initialQuery?.name ?? siteTest?.input.names.join("\n") ?? "");
  const [qtype, setQtype] = useState<DnsSiteOutcome["qtype"]>(
    initialQuery ? initialQueryType : siteTest?.input.qtype ?? "A",
  );
  const results: DnsSiteOutcome[] = siteTest
    ? siteTest.result ?? []
    : seedQuery ? [{ name: seedQuery.name, qtype: initialQueryType, result: seedQuery }] : [];
  const probe = resolverTest ? resolverTest.result : seedProbe;
  const probing = resolverTest?.running === true;
  const [role, setRole] = useState("all");
  const [country, setCountry] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(!initialStatus);
  const [pendingAction, setPendingAction] = useState<"refresh" | "flush" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshStatus = async () => {
    const next = await networkApi.dnsStatus();
    setStatus(next);
    return next;
  };

  const checkPublicResolvers = () => {
    if (resolverGeneration === undefined) return;
    return runResolverTest(resolverGeneration);
  };

  const needsEncryptedDns = Boolean(
    status && (!status.udp_dns_available || status.encrypted_dns_fallback),
  );

  useEffect(() => {
    if (initialStatus || !active) return;
    let alive = true;
    networkApi
      .dnsStatus()
      .then((next) => {
        if (!alive) return;
        setStatus(next);
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => { alive = false; };
  }, [initialStatus, active, siteTest?.running]);

  useEffect(() => {
    if (!active || !needsEncryptedDns || initialProbe || resolverTest || resolverGeneration === undefined) return;
    void runResolverTest(resolverGeneration);
  }, [active, needsEncryptedDns, initialProbe, resolverTest, resolverGeneration]);

  const visibleCatalog = useMemo(
    () => filterCatalog(catalog, role, country, search),
    [catalog, role, country, search],
  );

  const supportsChoices = supportsResolverChoices(status);

  const act = async (action: "refresh" | "flush", operation: () => Promise<unknown>) => {
    setPendingAction(action);
    setError(null);
    try {
      await operation();
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setPendingAction(null);
    }
  };

  const runQueries = () => {
    if (siteTest?.running) return;
    const parsed = parseSiteDomains(queryText);
    setError(parsed.error);
    if (parsed.error) return;
    void siteTests.run("sites", { names: parsed.names, qtype }, async (report) => {
      const outcomes: DnsSiteOutcome[] = [];
      for (const name of parsed.names) {
        try {
          const result = await networkApi.dnsQuery(name, qtype);
          outcomes.push({ name, qtype, result });
        } catch (failure) {
          outcomes.push({ name, qtype, error: describeFailure(failure) });
        }
        report([...outcomes]);
      }
      return outcomes;
    });
  };

  const flush = () =>
    void act("flush", async () => {
      const response = await networkApi.dnsFlush();
      notify(`Flushed ${response.entries_dropped} cached DNS entr${response.entries_dropped === 1 ? "y" : "ies"}.`);
      await refreshStatus();
    });

  if (loading) {
    return <Panel title={t("nav.dns")}><p role="status">Loading DNS status…</p></Panel>;
  }

  const resolverPreferences = status && <>
    <KeyValue label="Remote choice"><code dir="ltr">{status.remote_preference ?? "Unavailable"}</code></KeyValue>
    <KeyValue label="Local choice"><code dir="ltr">{status.local_preference ?? "Unavailable"}</code></KeyValue>
  </>;
  const resolverTags = status && <>
    <KeyValue label="Remote server">
      <span className="ui-code" dir="ltr">
        <TruncatedText text={status.remote_server ?? (supportsChoices ? "none" : "Unavailable")} maxChars={40} dir="ltr" />
      </span>
    </KeyValue>
    <KeyValue label="Local server">
      <span className="ui-code" dir="ltr">
        <TruncatedText text={status.local_server ?? (supportsChoices ? "none" : "Unavailable")} maxChars={40} dir="ltr" />
      </span>
    </KeyValue>
  </>;
  const pipelineGeneration = status && <KeyValue label="Generation"><span dir="ltr">{status.generation}</span></KeyValue>;

  return (
    <div className="dns-screen">
      {error && <ErrorBanner message={error} />}

      {needsEncryptedDns && (
        <Panel
          title="Plain DNS cannot work with this profile"
          className="dns-encrypted-guidance"
          guidance="This profile cannot carry UDP DNS. Check which public resolvers work through the tunnel, then choose a remote DoH or DoT resolver or keep Automatic for encrypted fallback. Recommended public resolvers include Cloudflare, Quad9 and Google."
          actions={
            <>
              <Button loading={probing} onClick={() => void checkPublicResolvers()}>Check public resolvers</Button>
              {!probing && (probe || resolverTest?.error) && <Button onClick={() => {
                resolverTests.clearFinished(String(resolverGeneration), { keepInput: true });
                setSeedProbe(undefined);
              }}>Clear resolver results</Button>}
            </>
          }
        >
          <div className="dns-encrypted-guidance__body">
            {compact ? <p>Use DoH or DoT for remote DNS.</p> : (
              <>
                <p>
                  The active profile cannot carry UDP DNS. Ordonnanz can still resolve names inside
                  the tunnel using DNS over HTTPS (DoH) or DNS over TLS (DoT).
                </p>
                <p className="ui-field__hint">
                  Recommended public resolvers: Cloudflare (1.1.1.1), Quad9 (9.9.9.9) and Google
                  (8.8.8.8). Choose a remote DoH or DoT resolver below, or keep Automatic to use the
                  encrypted fallback list.
                </p>
              </>
            )}
            {resolverTest?.error && (
              <p role="alert" className="dns-encrypted-guidance__error">
                {resolverTest.error}
              </p>
            )}
            {probing && (
              <p className="ui-field__hint" role="status">Checking public encrypted DNS resolvers in the background…</p>
            )}
            {probe ? (
              <div className="log-table-wrap">
                <table className="ui-table log-table dns-probe-table">
                  <caption className="ui-visually-hidden">
                    Public encrypted DNS resolver reachability
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Provider</th>
                      <th scope="col">Protocol</th>
                      <th scope="col">Endpoint</th>
                      <th scope="col">Result</th>
                    </tr>
                  </thead>
                  <tbody>
                    {probe.probes.map((entry) => (
                      <tr key={`${entry.provider}-${entry.protocol}`}>
                        <td>{entry.label}</td>
                        <td>
                          <Badge tone={entry.protocol === "doh" ? "info" : "neutral"}>
                            {entry.protocol.toUpperCase()}
                          </Badge>
                        </td>
                        <td className="ui-code" dir="ltr">
                          <TruncatedText text={entry.endpoint} maxChars={48} dir="ltr" />
                        </td>
                        <td>
                          <StatusBadge tone={entry.status === "reachable" ? "success" : "danger"}
                            status={entry.status === "reachable" && entry.latency_ms != null
                              ? `reachable · ${entry.latency_ms} ms`
                              : entry.status} />
                          {entry.status !== "reachable" && (
                            <span className="ui-field__hint dns-probe-detail">
                              {" "}
                              {entry.detail}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : !probing && !compact && (
              <p className="ui-field__hint">Run the check to see which public resolvers answer from this exit.</p>
            )}
            {probe && !probe.probes.some((entry) => entry.status === "reachable") && (
              <p className="ui-field__hint" role="alert">
                No public resolver answered through this profile. Try reconnecting or configure an
                encrypted resolver that is reachable from your server.
              </p>
            )}
          </div>
        </Panel>
      )}

      <div className="dns-workspace">
      <div className="dns-workspace__main">
      {supportsChoices ? (
        <DnsResolverChoices status={status} active={active} onSaved={setStatus} />
      ) : (
        <Panel title="DNS resolver choices" shortcut="dns.resolvers">
          <p role="status">{!status ? "DNS status unavailable."
            : compact ? "Restart the updated core when you can disconnect safely."
              : "The running core does not report DNS choices. Restart the updated core when you can disconnect safely. You can still test sites and inspect the active DNS pipeline below."}</p>
        </Panel>
      )}

      {supportsChoices && (
        <Panel
          title="DNS network path"
          shortcut="dns.map"
          guidance={compact
            ? "Direct names use the local resolver on the physical network. Proxied names use the remote resolver inside the VPN. Blocked names stop before reaching either resolver."
            : "How direct and proxied names move from the routing decision to a resolver and out to the network."}
        >
          <DnsNetworkMap status={status} />
        </Panel>
      )}

        <Panel
          title={compact ? "Test DNS" : "Test DNS for multiple sites"}
          shortcut="dns.tester"
          guidance="Test several domains at once and see each query's routing decision, resolver and network path."
          actions={!siteTest?.running && results.length > 0 && <Button onClick={() => {
            siteTests.clearFinished("sites", { keepInput: true });
            setSeedQuery(undefined);
          }}>Clear site results</Button>}
        >
          <form
            className="dns-query-form"
            onSubmit={(event) => {
              event.preventDefault();
              runQueries();
            }}
          >
            <TextAreaField
              label="Sites to test"
              shortcut="dns.sites"
              className="dns-query-sites"
              ltr
              rows={compact ? 3 : 4}
              value={queryText}
              onChange={(event) => setQueryText(event.target.value)}
              placeholder={compact ? "example.com\ncdn.local.example" : "example.com\ncdn.local.example\ngithub.com"}
              hint="One domain per line; commas also work. Duplicate names are tested once."
              required
            />
            {compact ? (
              <fieldset className="dns-query-record" data-shortcut="dns.query-type" tabIndex={-1}
                onFocus={(event) => {
                  if (event.target === event.currentTarget) {
                    event.currentTarget.querySelector<HTMLInputElement>("input:checked")?.focus({ preventScroll: true });
                  }
                }}>
                <legend className="ui-field__label">Record type</legend>
                <div className="dns-query-record__options">
                  {dnsRecordTypes.map(({ value, version }) => (
                    <label className="dns-query-record__option" key={value}>
                      <input type="radio" name={recordTypeGroup} value={value}
                        checked={qtype === value} onChange={() => setQtype(value)} />
                      <span>
                        <strong>{value}</strong>{" "}<small>{version}</small>
                      </span>
                    </label>
                  ))}
                </div>
              </fieldset>
            ) : (
              <SelectField
                label="Record type"
                shortcut="dns.query-type"
                value={qtype}
                onChange={(event) => setQtype(event.target.value as DnsSiteOutcome["qtype"])}
              >
                {dnsRecordTypes.map(({ value, version }) => <option key={value} value={value}>{value} ({version})</option>)}
              </SelectField>
            )}
            <Button type="submit" variant="primary" shortcut="dns.query-run" loading={siteTest?.running}>
              Test sites
            </Button>
          </form>
          {siteTest?.running && (
            <p className="ui-field__hint" role="status">
              DNS tests running in the background · {results.length} of {siteTest.input.names.length} complete
            </p>
          )}
          {results.length === 0 ? !siteTest?.running && !compact && (
            <EmptyState
              title="No DNS tests run"
              description="Enter one or more domain names to compare their routing decision, resolver and path."
            />
          ) : (
            <div className="dns-site-results" role="region" aria-label="DNS site test results">
              {!siteTest?.running && <p className="ui-field__hint" role="status">
                Tested {results.length} site{results.length === 1 ? "" : "s"}.
              </p>}
              <ul className="dns-site-results__list">
                {results.map((outcome) => (
                  <SiteResult key={`${outcome.name}-${outcome.qtype}`} outcome={outcome} />
                ))}
              </ul>
            </div>
          )}
        </Panel>
      </div>
      <div className="dns-workspace__side">
        <Panel
          title="Active DNS pipeline"
          shortcut="dns.pipeline"
          guidance="Effective resolvers after your choices and profile DNS rules."
          actions={
            <>
              <Button disabled={pendingAction !== null} loading={pendingAction === "refresh"}
                onClick={() => void act("refresh", refreshStatus)}>
                Refresh status
              </Button>
              <Button shortcut="dns.flush" disabled={pendingAction !== null} loading={pendingAction === "flush"}
                onClick={flush}>Flush cache</Button>
            </>
          }
        >
          {status ? (
            <>
              <dl className="connection-metrics__grid">
                <KeyValue label="Mode"><Badge tone="info">{status.mode}</Badge></KeyValue>
                {!compact && resolverPreferences}
                <KeyValue label="Final server">
                  <span className="ui-code" dir="ltr">
                    <TruncatedText text={status.final_server ?? "none"} maxChars={40} dir="ltr" />
                  </span>
                </KeyValue>
                {!compact && resolverTags}
                <KeyValue label="Cache entries"><span dir="ltr">{status.cache_entries}</span></KeyValue>
                {!compact && pipelineGeneration}
              </dl>
              {status.servers.length === 0 ? (
                <EmptyState
                  title="No active resolvers"
                  description={compact ? undefined : "Connect a profile to build the DNS pipeline. Saved DNS choices apply on the next connection."}
                />
              ) : (
                <div className="log-table-wrap">
                  <table className="ui-table log-table dns-pipeline-table">
                    <caption className="ui-visually-hidden">Configured DNS servers</caption>
                    <thead>
                      <tr><th scope="col">Tag</th><th scope="col">Address</th><th scope="col">Path</th><th scope="col">Role</th></tr>
                    </thead>
                    <tbody>
                      {status.servers.map((server) => (
                        <tr key={server.tag}>
                          <td><TruncatedText text={server.tag} maxChars={28} /></td>
                          <td className="ui-code" dir="ltr">
                            <TruncatedText text={server.address} maxChars={48} dir="ltr" />
                          </td>
                          <td>
                            <Badge tone={server.path === "tunnel" ? "info" : "success"}>
                              {server.path === "tunnel" ? "VPN tunnel" : "Local network"}
                            </Badge>
                          </td>
                          <td>
                            {server.tag === status.final_server ? (
                              <Badge tone="accent">final</Badge>
                            ) : server.tag === status.local_server || server.tag === status.remote_server ? (
                              <Badge>selected</Badge>
                            ) : (
                              <Badge>split</Badge>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {compact && <details className="dns-runtime-details">
                <summary>Pipeline details</summary>
                <dl className="connection-metrics__grid">
                  {resolverPreferences}
                  {resolverTags}
                  {pipelineGeneration}
                </dl>
              </details>}
            </>
          ) : (
            <p className="ui-field__hint">DNS status unavailable.</p>
          )}
        </Panel>
      </div>
      </div>

      <Panel
        title="Resolver catalog"
        shortcut="dns.catalog"
        guidance={compact
          ? "The control plane supplies this catalog. Configured profile resolvers appear in Active DNS pipeline."
          : "Bundled resolver catalog is supplied by the server control plane; filter by role, country or operator."}
      >
        <div className="dns-catalog-filters">
          <SelectField label="Role" shortcut="dns.catalog-role" value={role} onChange={(event) => setRole(event.target.value)}>
            <option value="all">All roles</option>
            <option value="system">System</option>
            <option value="tunneled">Tunneled</option>
            <option value="bootstrap">Bootstrap</option>
          </SelectField>
          <TextField label="Country ISO" shortcut="dns.catalog-country" ltr value={country} onChange={(event) => setCountry(event.target.value)} placeholder="DE" />
          <TextField label="Search catalog" shortcut="dns.catalog-search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="operator, ASN, id" />
        </div>
        {visibleCatalog.length === 0 ? (
          <EmptyState
            title={catalog.length === 0 ? "No local resolver catalog loaded" : "No resolvers match the filter"}
            description={compact ? undefined : catalog.length === 0
              ? "Configured profile resolvers appear above; catalog sync is provided by the server control plane."
              : "Try a different role, country or search term."}
          />
        ) : (
          <div className="log-table-wrap">
            <table className="ui-table log-table dns-catalog-table">
              <caption className="ui-visually-hidden">Resolver catalog</caption>
              <thead>
                <tr>
                  <th scope="col">ID</th>
                  <th scope="col">Operator</th>
                  <th scope="col">Country</th>
                  <th scope="col">ASN</th>
                  <th scope="col">Protocols</th>
                  <th scope="col" data-align="end">Score</th>
                </tr>
              </thead>
              <tbody>
                {visibleCatalog.map((entry) => (
                  <tr key={entry.id}>
                    <td><TruncatedText text={entry.id} maxChars={32} /></td>
                    <td><TruncatedText text={entry.operator} maxChars={40} /></td>
                    <td dir="ltr">{entry.country_iso ?? "anycast"}</td>
                    <td dir="ltr">{entry.asn ?? "—"}</td>
                    <td>{entry.protocols.map((protocol) => <Badge key={protocol}>{protocol}</Badge>)}</td>
                    <td dir="ltr" data-align="end">{entry.score ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
};
