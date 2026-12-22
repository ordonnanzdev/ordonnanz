import type {
  NetworkMapResponse,
  ProxyStatusResponse,
  RoutingConfigResponse,
} from "./daemonApi";
import type { StatusResponse } from "./bridge/types";
import { connectionModeOption } from "./connectionModes";
import { routingFinalTarget, routingRuleTarget } from "./routingConfig";

export type RoutingGraphAction = "bypass" | "tunnel" | "block";

export interface RoutingGraphRuleView {
  index: number;
  outbound: string;
  action: RoutingGraphAction;
  actionLabel: string;
  summary: string;
  matchers: string[];
}

export interface RoutingGraphData {
  mode: string;
  modeLabel: string;
  state: string;
  active: boolean;
  profile: string | null;
  appliedGeneration: number | null;
  tunConfigured: boolean;
  tunActive: boolean;
  localProxyConfigured: boolean;
  localProxyActive: boolean;
  proxyBind: string | null;
  osProxyConfigured: boolean;
  osProxyActive: boolean;
  osProxyTargets: string[];
  osProxyBypass: string[];
  rules: RoutingGraphRuleView[];
  bypassRules: RoutingGraphRuleView[];
  tunnelRules: RoutingGraphRuleView[];
  blockRules: RoutingGraphRuleView[];
  finalOutbound: string;
  finalAction: RoutingGraphAction;
  hasAppliedConfig: boolean;
  defaultGateway: string | null;
  defaultInterface: string | null;
  upInterfaces: number;
  totalInterfaces: number;
  dnsServers: string[];
  dnsSource: string;
  resolver: string | null;
}

const MATCHER_KEYS = [
  "domain",
  "domain_suffix",
  "domain_keyword",
  "domain_regex",
  "ip_cidr",
  "geosite",
  "geoip",
  "network",
  "protocol",
  "process_name",
] as const;

const classifyOutbound = (tag: string): RoutingGraphAction => {
  if (tag === "direct") return "bypass";
  if (tag === "reject") return "block";
  return "tunnel";
};

const actionLabel = (action: RoutingGraphAction, outbound: string): string => {
  if (action === "bypass") return "bypass → direct";
  if (action === "block") return "block → reject";
  return `tunnel → ${outbound || "unassigned"}`;
};

const shortMatcher = (key: string, values: string[]): string => {
  if (values.length === 0) return "";
  if (values.length <= 2) return `${key}: ${values.join(", ")}`;
  return `${key} (${values.length})`;
};

const describeRule = (rule: Record<string, unknown>): { summary: string; matchers: string[] } => {
  const parts: string[] = [];
  const matchers: string[] = [];
  for (const key of MATCHER_KEYS) {
    const value = rule[key];
    if (Array.isArray(value)) {
      const strings = value.filter((item): item is string => typeof item === "string" && item.length > 0);
      if (strings.length > 0) {
        parts.push(`${key}=${strings.join(",")}`);
        matchers.push(shortMatcher(key, strings));
      }
    } else if (typeof value === "string" && value.length > 0) {
      parts.push(`${key}=${value}`);
      matchers.push(`${key}: ${value}`);
    }
  }
  return {
    summary: parts.length > 0 ? parts.join(" ") : "catch-all",
    matchers,
  };
};

const asRecord = (value: unknown): Record<string, unknown> | null =>
  value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;

export const buildRoutingGraph = (
  map: NetworkMapResponse,
  status: StatusResponse | null,
  proxy: ProxyStatusResponse | null,
  routingConfig: RoutingConfigResponse | null,
): RoutingGraphData => {
  const mode = proxy?.mode ?? "";
  const option = connectionModeOption(mode);
  const active = status?.state === "active";
  const osProxyTargets = [
    map.proxy.http_proxy,
    map.proxy.https_proxy,
    map.proxy.socks_proxy,
    map.proxy.auto_config_url,
  ].filter((value): value is string => typeof value === "string" && value.length > 0);
  const osProxyBypass = map.proxy.bypass ?? [];

  const config = asRecord(routingConfig?.config);
  const route = asRecord(config?.route);
  const rawRules = Array.isArray(route?.rules)
    ? route.rules.map((rule) => asRecord(rule)).filter((rule): rule is Record<string, unknown> => Boolean(rule))
    : [];
  const rules: RoutingGraphRuleView[] = rawRules.map((rule, index) => {
    const outbound = routingRuleTarget(rule);
    const action = classifyOutbound(outbound);
    const described = describeRule(rule);
    return {
      index,
      outbound,
      action,
      actionLabel: actionLabel(action, outbound),
      summary: described.summary,
      matchers: described.matchers,
    };
  });
  const hasAppliedConfig = Boolean(config);
  const finalOutbound = config ? routingFinalTarget(config) || "unset" : "not configured";
  const finalAction = hasAppliedConfig ? classifyOutbound(finalOutbound) : "tunnel";
  const defaultRoute = map.default_routes[0] ?? null;
  const proxyBind = proxy?.bind ?? null;

  return {
    mode: mode || "unknown",
    modeLabel: mode ? option.label : "Mode not reported",
    state: status?.state ?? "unknown",
    active,
    profile: status?.profile ?? null,
    appliedGeneration: routingConfig?.generation ?? null,
    tunConfigured: option.usesTun,
    tunActive: active && option.usesTun,
    localProxyConfigured: option.usesLocalProxy,
    localProxyActive: proxy?.running ?? false,
    proxyBind,
    osProxyConfigured: option.usesOsProxy,
    osProxyActive: active && option.usesOsProxy,
    osProxyTargets,
    osProxyBypass,
    rules,
    bypassRules: rules.filter((rule) => rule.action === "bypass"),
    tunnelRules: rules.filter((rule) => rule.action === "tunnel"),
    blockRules: rules.filter((rule) => rule.action === "block"),
    finalOutbound,
    finalAction,
    hasAppliedConfig,
    defaultGateway: defaultRoute?.gateway ?? null,
    defaultInterface: defaultRoute?.interface ?? null,
    upInterfaces: map.interfaces.filter((interfaceView) => interfaceView.up).length,
    totalInterfaces: map.interfaces.length,
    dnsServers: map.dns.servers,
    dnsSource: map.dns.source,
    resolver: status?.resolver ?? null,
  };
};
