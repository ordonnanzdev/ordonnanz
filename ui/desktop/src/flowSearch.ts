//! Shared flow search and filter model for Connections and Routing System.
//!
//! Invariants: token matching is pure, case-insensitive and AND-composed across
//! whitespace-separated tokens. It searches metadata only (never packet payloads or
//! secrets) and treats invalid IP/CIDR tokens as plain text.

import type { ConnectionView, NetworkMapResponse } from "./daemonApi";

export type FlowTransportToken = "tcp" | "udp";
export type FlowOutcomeToken = "direct" | "proxy" | "blocked";

export type FlowQueryToken =
  | { kind: "transport"; value: FlowTransportToken; raw: string }
  | { kind: "outcome"; value: FlowOutcomeToken; raw: string }
  | { kind: "ip"; value: string; raw: string; family: 4 | 6; parsed: bigint }
  | {
      kind: "cidr";
      value: string;
      raw: string;
      family: 4 | 6;
      network: bigint;
      prefix: number;
    }
  | { kind: "text"; value: string; raw: string };

export interface FlowFilterOptions {
  transport?: string;
  outcome?: string;
}

interface ParsedIp {
  family: 4 | 6;
  value: bigint;
}

const parseIpv4 = (value: string): bigint | null => {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  let result = 0n;
  for (const part of parts) {
    if (!/^[0-9]{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    result = (result << 8n) | BigInt(octet);
  }
  return result;
};

const parseIpv6 = (value: string): bigint | null => {
  if (!value.includes(":")) return null;
  if (value.includes("%")) return null;
  const doubleIndex = value.indexOf("::");
  if (doubleIndex !== -1 && value.indexOf("::", doubleIndex + 2) !== -1) return null;
  let head: string[];
  let tail: string[] = [];
  if (doubleIndex === -1) {
    head = value.split(":");
  } else {
    const left = value.slice(0, doubleIndex);
    const right = value.slice(doubleIndex + 2);
    head = left ? left.split(":") : [];
    tail = right ? right.split(":") : [];
  }
  const parseGroups = (groups: string[]): bigint | null => {
    let result = 0n;
    for (const group of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
      result = (result << 16n) | BigInt(Number.parseInt(group, 16));
    }
    return result;
  };
  if (doubleIndex === -1) {
    if (head.length !== 8) return null;
    return parseGroups(head);
  }
  const missing = 8 - (head.length + tail.length);
  if (missing < 1) return null;
  const fill = Array.from({ length: missing }, () => "0");
  return parseGroups([...head, ...fill, ...tail]);
};

const parseIpLiteral = (value: string): ParsedIp | null => {
  const lower = value.toLowerCase();
  const v4 = parseIpv4(lower);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = parseIpv6(lower);
  if (v6 !== null) return { family: 6, value: v6 };
  return null;
};

const prefixMatches = (ip: ParsedIp, family: 4 | 6, network: bigint, prefix: number): boolean => {
  if (ip.family !== family) return false;
  const shift = BigInt((family === 4 ? 32 : 128) - prefix);
  return (ip.value >> shift) === (network >> shift);
};

interface ParsedCidr {
  family: 4 | 6;
  network: bigint;
  prefix: number;
}

const parseCidrLiteral = (value: string): ParsedCidr | null => {
  const slash = value.indexOf("/");
  if (slash <= 0 || slash === value.length - 1) return null;
  const parsed = parseIpLiteral(value.slice(0, slash));
  const prefixText = value.slice(slash + 1);
  if (!parsed || !/^[0-9]{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  const maxPrefix = parsed.family === 4 ? 32 : 128;
  if (prefix < 0 || prefix > maxPrefix) return null;
  return { family: parsed.family, network: parsed.value, prefix };
};

/** Whether a token is a syntactically valid IPv4/IPv6 literal or CIDR prefix. */
export const isValidIpOrCidrToken = (value: string): boolean => {
  const trimmed = value.trim().toLowerCase();
  return parseIpLiteral(trimmed) !== null || parseCidrLiteral(trimmed) !== null;
};

const cidrOverlaps = (left: ParsedCidr, right: ParsedCidr): boolean => {
  if (left.family !== right.family) return false;
  const minPrefix = Math.min(left.prefix, right.prefix);
  const shift = BigInt((left.family === 4 ? 32 : 128) - minPrefix);
  return (left.network >> shift) === (right.network >> shift);
};

/** Split an endpoint string into its host without guessing a port for IPv6. */
export const splitEndpointHost = (value: string): string => {
  const trimmed = value.trim();
  if (!trimmed) return "";
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end > 1) return trimmed.slice(1, end);
    return trimmed;
  }
  const colonCount = (trimmed.match(/:/g) ?? []).length;
  if (colonCount === 1) {
    const index = trimmed.lastIndexOf(":");
    const port = trimmed.slice(index + 1);
    if (/^[0-9]+$/.test(port)) return trimmed.slice(0, index);
  }
  return trimmed;
};

const endpointIps = (connection: ConnectionView): ParsedIp[] => {
  const hosts = [connection.source, connection.destination].map(splitEndpointHost);
  return hosts
    .map((host) => parseIpLiteral(host))
    .filter((value): value is ParsedIp => value !== null);
};

/** Parse a query into typed, AND-composed tokens. */
export const parseFlowQuery = (query: string): FlowQueryToken[] => {
  const rawTokens = query.trim().split(/\s+/).filter(Boolean);
  const tokens: FlowQueryToken[] = [];
  for (const raw of rawTokens) {
    const lower = raw.toLowerCase();
    if (lower === "tcp" || lower === "udp") {
      tokens.push({ kind: "transport", value: lower, raw });
      continue;
    }
    if (lower === "direct" || lower === "proxy" || lower === "blocked") {
      tokens.push({ kind: "outcome", value: lower, raw });
      continue;
    }
    const slash = lower.indexOf("/");
    if (slash > 0 && slash < lower.length - 1 && lower.indexOf("/", slash + 1) === -1) {
      const address = lower.slice(0, slash);
      const prefixText = lower.slice(slash + 1);
      const parsed = parseIpLiteral(address);
      if (parsed && /^[0-9]{1,3}$/.test(prefixText)) {
        const prefix = Number(prefixText);
        const maxPrefix = parsed.family === 4 ? 32 : 128;
        if (prefix >= 0 && prefix <= maxPrefix) {
          tokens.push({
            kind: "cidr",
            value: lower,
            raw,
            family: parsed.family,
            network: parsed.value,
            prefix,
          });
          continue;
        }
      }
    }
    const parsedIp = parseIpLiteral(lower);
    if (parsedIp) {
      tokens.push({
        kind: "ip",
        value: lower,
        raw,
        family: parsedIp.family,
        parsed: parsedIp.value,
      });
      continue;
    }
    tokens.push({ kind: "text", value: lower, raw });
  }
  return tokens;
};

/** Explicit outcome for a flow, falling back to a legacy outbound tag only for search. */
export const connectionOutcome = (connection: ConnectionView): FlowOutcomeToken | null => {
  switch (connection.decision) {
    case "direct":
      return "direct";
    case "proxy":
      return "proxy";
    case "block":
      return "blocked";
    default:
      break;
  }
  const outbound = (connection.outbound ?? "").trim().toLowerCase();
  if (outbound === "direct") return "direct";
  if (outbound === "proxy") return "proxy";
  if (outbound === "reject") return "blocked";
  return null;
};

const ruleSearchFields = (rule: number | null | undefined): string[] => {
  if (rule === null || rule === undefined) return ["final", "final rule"];
  const index = Number(rule);
  return [
    String(index),
    "#" + String(index + 1),
    "rule " + String(index + 1),
    "rule " + String(index),
  ];
};

const flowSearchFields = (connection: ConnectionView): string[] =>
  [
    connection.source,
    connection.destination,
    connection.domain ?? "",
    connection.outbound,
    connection.stage ?? "",
    connection.stage ? "stage:" + connection.stage : "",
    connection.close_reason ?? "",
    connection.app?.name ?? "",
    connection.app?.executable_path ?? "",
    connection.app?.bundle_id ?? "",
    ...ruleSearchFields(connection.rule),
  ]
    .filter(Boolean)
    .map((value) => value.toLowerCase());

const matchesFlowToken = (connection: ConnectionView, token: FlowQueryToken): boolean => {
  switch (token.kind) {
    case "transport":
      return (connection.transport ?? "").toLowerCase() === token.value;
    case "outcome":
      return connectionOutcome(connection) === token.value;
    case "ip":
      return endpointIps(connection).some(
        (ip) => ip.family === token.family && ip.value === token.parsed,
      );
    case "cidr":
      return endpointIps(connection).some((ip) =>
        prefixMatches(ip, token.family, token.network, token.prefix),
      );
    case "text":
      return flowSearchFields(connection).some((field) => field.includes(token.value));
  }
};

/** Match one flow against parsed tokens; all tokens must match. */
export const matchesFlowConnection = (
  connection: ConnectionView,
  tokens: FlowQueryToken[],
): boolean => tokens.every((token) => matchesFlowToken(connection, token));

/** Filter flows by quick transport/outcome options and the shared query tokens. */
export const filterFlows = (
  connections: ConnectionView[],
  query: string,
  options: FlowFilterOptions = {},
): ConnectionView[] => {
  const tokens = parseFlowQuery(query);
  const transport = (options.transport ?? "all").toLowerCase();
  const outcome = (options.outcome ?? "all").toLowerCase();
  return connections.filter((connection) => {
    if (transport !== "all" && (connection.transport ?? "").toLowerCase() !== transport) {
      return false;
    }
    if (outcome !== "all") {
      if (outcome === "direct" || outcome === "proxy" || outcome === "blocked") {
        if (connectionOutcome(connection) !== outcome) return false;
      } else if (outcome === "pending" || outcome === "unknown") {
        if ((connection.decision ?? "unknown") !== outcome) return false;
      } else {
        return false;
      }
    }
    return matchesFlowConnection(connection, tokens);
  });
};

/** Active quick-filter and query tokens in display order. */
export const flowFilterTokens = (query: string, options: FlowFilterOptions = {}): string[] => {
  const tokens: string[] = [];
  if (options.transport && options.transport !== "all") tokens.push(options.transport.toLowerCase());
  if (options.outcome && options.outcome !== "all") tokens.push(options.outcome.toLowerCase());
  for (const raw of query.trim().split(/\s+/).filter(Boolean)) tokens.push(raw);
  return tokens;
};

export const hasActiveFlowFilter = (query: string, options: FlowFilterOptions = {}): boolean =>
  flowFilterTokens(query, options).length > 0;

export const describeFlowFilters = (query: string, options: FlowFilterOptions = {}): string =>
  flowFilterTokens(query, options).join(" ");

export interface RoutingRuleSearchTarget {
  index: number;
  outbound: string;
  action: "bypass" | "tunnel" | "block";
  summary: string;
  matchers: string[];
}

/** Match one routing rule against the shared query model for highlighting. */
export const matchesRoutingRule = (
  rule: RoutingRuleSearchTarget,
  tokens: FlowQueryToken[],
): boolean => {
  const fields = [
    rule.outbound,
    rule.action,
    rule.summary,
    ...rule.matchers,
    String(rule.index),
    "#" + String(rule.index + 1),
    "rule " + String(rule.index + 1),
    "rule " + String(rule.index),
  ]
    .filter(Boolean)
    .map((value) => value.toLowerCase());
  return tokens.every((token) => {
    if (token.kind === "outcome") {
      const wanted =
        token.value === "direct" ? "bypass" : token.value === "proxy" ? "tunnel" : "block";
      return rule.action === wanted;
    }
    return fields.some((field) => field.includes(token.value));
  });
};

/** Whether any OS network-map field matches the text/IP/CIDR part of the query. */
export const matchesNetworkMap = (
  map: NetworkMapResponse,
  tokens: FlowQueryToken[],
): boolean => {
  const relevant = tokens.filter(
    (token) => token.kind === "text" || token.kind === "ip" || token.kind === "cidr",
  );
  if (relevant.length === 0) return false;
  const fields: string[] = [
    map.hostname,
    map.platform,
    map.dns.source,
    map.proxy.source,
    ...map.notes,
    ...map.dns.servers,
    ...map.dns.search_domains,
    ...map.proxy.bypass,
    map.proxy.http_proxy ?? "",
    map.proxy.https_proxy ?? "",
    map.proxy.socks_proxy ?? "",
    map.proxy.auto_config_url ?? "",
  ];
  const ips: ParsedIp[] = [];
  const cidrs: ParsedCidr[] = [];
  const addIp = (value: string) => {
    const parsed = parseIpLiteral(splitEndpointHost(value));
    if (parsed) ips.push(parsed);
  };
  const addCidr = (value: string) => {
    const parsed = parseCidrLiteral(value);
    if (parsed) cidrs.push(parsed);
  };
  for (const app of map.detected_apps ?? []) {
    fields.push(
      app.id,
      app.name,
      app.kind,
      app.path ?? "",
      ...app.sources,
      ...app.evidence,
      ...app.ports.map((port) => String(port)),
      ...app.pids.map((pid) => String(pid)),
    );
  }
  for (const conflict of map.conflicts ?? []) {
    fields.push(
      conflict.code,
      conflict.severity,
      conflict.summary,
      conflict.detail ?? "",
      conflict.app_id ?? "",
      conflict.app_name ?? "",
    );
  }
  for (const orphan of map.orphans ?? []) {
    fields.push(
      orphan.kind,
      orphan.target,
      orphan.reason,
      orphan.owner ?? "",
      orphan.detail ?? "",
      orphan.pid ? String(orphan.pid) : "",
    );
  }
  for (const iface of map.interfaces) {
    fields.push(iface.name, iface.description ?? "", iface.kind, iface.mac_address ?? "");
    for (const address of iface.addresses) {
      fields.push(address.address, address.scope ?? "");
      addIp(address.address);
      if (typeof address.prefix_len === "number") {
        addCidr(address.address + "/" + String(address.prefix_len));
      }
    }
  }
  for (const route of map.routes) {
    fields.push(route.destination, route.gateway ?? "", route.interface ?? "", route.family);
    addIp(route.destination);
    addCidr(route.destination);
    if (route.gateway) addIp(route.gateway);
  }
  for (const server of map.dns.servers) addIp(server);
  const lowerFields = fields.filter(Boolean).map((value) => value.toLowerCase());
  return relevant.every((token) => {
    if (token.kind === "text") {
      return lowerFields.some((field) => field.includes(token.value));
    }
    if (token.kind === "ip") {
      return ips.some((ip) => ip.family === token.family && ip.value === token.parsed);
    }
    if (token.kind === "cidr") {
      if (ips.some((ip) => prefixMatches(ip, token.family, token.network, token.prefix))) {
        return true;
      }
      return cidrs.some((range) =>
        cidrOverlaps(range, {
          family: token.family,
          network: token.network,
          prefix: token.prefix,
        }),
      );
    }
    return false;
  });
};
