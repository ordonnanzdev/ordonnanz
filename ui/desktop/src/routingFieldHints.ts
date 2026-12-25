import type { JsonObject } from "./profileConfig";
import { asObject, readString } from "./profileConfig";
import { isValidIpOrCidrToken } from "./flowSearch";
import { GEOIP_TAG_SUGGESTIONS, GEOSITE_TAG_SUGGESTIONS } from "./routingRuleSetCatalog";
import {
  ROUTING_RULE_LIST_FIELDS,
  BALANCER_STRATEGIES,
  routingBalancers,
  routingFinal,
  routingFinalBalancer,
  routingGroupList,
  routingGroupMembers,
  routingOutbounds,
  routingRules,
  type RoutingRuleListField,
} from "./routingConfig";

export const ROUTING_FIELD_SUGGESTIONS: Record<RoutingRuleListField, string[]> = {
  domain: ["localhost", "example.com", "example.net", "router.local"],
  domain_suffix: [".ir", ".local", ".lan", ".example", ".internal", ".arpa", ".home", ".test"],
  domain_keyword: ["ads", "tracker", "telemetry", "analytics", "pixel", "banner"],
  domain_regex: ["^ads\\.", ".*\\.doubleclick\\.net$", ".*\\.example\\.com$"],
  ip_cidr: [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
  ],
  geoip: Array.from(new Set([
    "geoip-ir",
    "geoip-cn",
    "geoip-ru",
    "private",
    ...GEOIP_TAG_SUGGESTIONS,
  ])),
  geosite: Array.from(new Set([
    "geosite-category-ads-all",
    "geosite-category-ads",
    "geosite-ir",
    "geosite-cn",
    ...GEOSITE_TAG_SUGGESTIONS,
  ])),
  process_name: ["chrome", "firefox", "safari", "Telegram", "Spotify", "curl"],
};

export const ROUTING_PROTOCOL_SUGGESTIONS = ["tls", "http", "quic", "dns", "ssh", "bittorrent"];

/** Collect values already used for one rule field across the current document. */
export const existingRoutingFieldValues = (
  config: JsonObject,
  field: RoutingRuleListField,
): string[] => {
  const values = new Set<string>();
  for (const rule of routingRules(config)) {
    const raw = rule[field];
    if (Array.isArray(raw)) {
      for (const entry of raw) {
        if (typeof entry === "string" && entry.trim()) values.add(entry.trim());
      }
    } else if (typeof raw === "string" && raw.trim()) {
      values.add(raw.trim());
    }
  }
  return Array.from(values);
};

/** Return suggestion candidates matching the current query, excluding existing tokens. */
export const suggestRoutingFieldValues = (
  field: RoutingRuleListField,
  query: string,
  existing: string[] = [],
  exclude: string[] = [],
): string[] => {
  const needle = query.trim().toLowerCase();
  const excluded = new Set(exclude.map((value) => value.toLowerCase()));
  const seen = new Set<string>();
  const combined: string[] = [];
  for (const candidate of [...ROUTING_FIELD_SUGGESTIONS[field], ...existing]) {
    const key = candidate.trim().toLowerCase();
    if (!key || seen.has(key) || excluded.has(key)) continue;
    seen.add(key);
    combined.push(candidate.trim());
  }
  const prefix = field === "geosite" ? "geosite-" : field === "geoip" ? "geoip-" : "";
  const starts: string[] = [];
  const prefixedStarts: string[] = [];
  const includes: string[] = [];
  for (const candidate of combined) {
    const lower = candidate.toLowerCase();
    if (!needle || lower.startsWith(needle)) starts.push(candidate);
    else if (prefix && lower.startsWith(prefix + needle)) prefixedStarts.push(candidate);
    else if (lower.includes(needle)) includes.push(candidate);
  }
  return [...starts, ...prefixedStarts, ...includes].slice(0, 12);
};

const HOSTNAME_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export const isValidHostname = (value: string, allowLeadingDot = false): boolean => {
  let candidate = value.trim();
  if (!candidate || candidate.length > 253) return false;
  if (candidate.startsWith(".")) {
    if (!allowLeadingDot) return false;
    candidate = candidate.slice(1);
  }
  if (!candidate || candidate.endsWith(".")) return false;
  return candidate.split(".").every((label) => HOSTNAME_LABEL.test(label));
};

/** Validate one token for a rule field, returning an actionable message or null. */
export const validateRoutingFieldToken = (
  field: RoutingRuleListField,
  rawValue: string,
): string | null => {
  const value = rawValue.trim();
  if (!value) return "Enter a value before adding it.";
  if (/[\u0000-\u001f\u007f]/.test(value)) return "Control characters are not allowed.";
  switch (field) {
    case "domain":
      if (value.includes("/") || value.includes(":") || /\s/.test(value)) {
        return "Enter a hostname without a scheme, port or path, for example example.com.";
      }
      return isValidHostname(value, false)
        ? null
        : "Invalid hostname. Use letters, digits, dots and hyphens, for example example.com.";
    case "domain_suffix":
      if (value.includes("/") || value.includes(":") || /\s/.test(value)) {
        return "Enter a domain suffix such as .ir or .local, without a scheme, port or path.";
      }
      return isValidHostname(value, true)
        ? null
        : "Invalid domain suffix. Use a leading dot and valid domain labels, for example .ir or .local.";
    case "domain_keyword":
      if (/\s/.test(value)) return "Domain keywords cannot contain spaces; add one keyword per entry.";
      return value.length <= 128 ? null : "Domain keyword is too long (maximum 128 characters).";
    case "domain_regex": {
      if (/\(\?<?[=!]|\\[1-9]/.test(value)) {
        return "Use RE2-compatible syntax; look-around and backreferences are not supported.";
      }
      try {
        new RegExp(value);
        return null;
      } catch {
        return "Invalid regular expression syntax. Fix the pattern before adding it.";
      }
    }
    case "ip_cidr":
      return isValidIpOrCidrToken(value)
        ? null
        : "Invalid IP or CIDR. Use an IPv4/IPv6 address or prefix such as 10.0.0.0/8 or ::1/128.";
    case "geoip":
    case "geosite":
      // The daemon appends the full hosted-domain list checksum to this managed tag.
      if (field === "geosite" && value.startsWith("geosite-ir-hosted-")) {
        return /^geosite-ir-hosted-[0-9a-fA-F]{64}$/.test(value)
          ? null
          : "Invalid Bypass Iran Geosite tag. Reapply Bypass Iran to restore the managed tag.";
      }
      return /^[a-z0-9][a-z0-9_!@-]{0,63}$/i.test(value)
        ? null
        : (field === "geoip"
          ? "Invalid GeoIP code. Use letters, digits, hyphens, underscores, @ or !, for example ir or geoip-microsoft."
          : "Invalid Geosite code. Use letters, digits, hyphens, underscores, @ or !, for example category-ads-all or geosite-microsoft@cn.");
    case "process_name":
      if (value.includes("/") || value.includes("\\")) {
        return "Enter a process name, not a file path (for example chrome or Telegram).";
      }
      return value.length <= 128 ? null : "Process name is too long (maximum 128 characters).";
  }
};

export const validateRoutingProtocolToken = (rawValue: string): string | null => {
  const value = rawValue.trim();
  if (!value) return "Enter a protocol name before adding it.";
  return /^[a-z][a-z0-9+.-]{0,31}$/i.test(value)
    ? null
    : "Invalid protocol. Use a short sniffed protocol name such as tls, http or quic.";
};

export interface RoutingDraftIssue {
  pointer: string;
  message: string;
  severity: "error" | "warning";
}

const routingDuration = /^(?:(?:\d+(?:\.\d*)?|\.\d+)(?:ns|us|µs|μs|ms|s|m|h))+$/u;
const positiveRoutingDuration = (value: unknown): boolean =>
  typeof value === "string" && routingDuration.test(value) && /[1-9]/.test(value);

export const validateRoutingProbe = (config: JsonObject): RoutingDraftIssue[] => {
  const observer = asObject(asObject(config.route)?.observatory);
  if (!observer) return [];
  const burst = observer.mode === "burst";
  const probe = asObject(observer.probe ?? observer.pingConfig);
  const urlField = burst ? "probe/destination" : "probe_url";
  const issues: RoutingDraftIssue[] = [];
  const add = (field: string, message: string) =>
    issues.push({ pointer: "/route/observatory/" + field, message, severity: "error" });
  if (observer.mode !== "background" && observer.mode !== "burst") {
    add("mode", "Choose periodic reachability or rolling latency and failures.");
  }
  try {
    const url = new URL(readString(burst ? probe?.destination : observer.probe_url ?? observer.probeUrl));
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error();
  } catch {
    add(urlField, "Enter an HTTP or HTTPS probe URL without a username or password.");
  }
  const prefixes = routingGroupList(observer.subject_selector ?? observer.subjectSelector);
  if (!routingOutbounds(config).some((outbound) => readString(outbound.type) === "vless" &&
      prefixes.some((prefix) => prefix.trim() && readString(outbound.tag).startsWith(prefix)))) {
    add("subject_selector", "Choose probe prefixes that cover at least one VLESS outbound.");
  }
  if (burst && probe?.sampling !== undefined &&
      (typeof probe.sampling !== "number" || !Number.isInteger(probe.sampling) || probe.sampling < 1 || probe.sampling > 1024)) {
    add("probe/sampling", "Keep between 1 and 1024 samples per outbound.");
  }
  const method = probe?.http_method ?? probe?.httpMethod;
  if (burst && method !== undefined && method !== "GET" && method !== "HEAD") {
    add("probe/http_method", "Choose HEAD or GET for the HTTP probe.");
  }
  for (const [field, value] of burst
    ? [["probe/interval", probe?.interval], ["probe/timeout", probe?.timeout]] as const
    : [["probe_interval", observer.probe_interval ?? observer.probeInterval]] as const) {
    if (value !== undefined && value !== "" && !positiveRoutingDuration(value)) {
      add(field, "Enter a positive duration such as 500ms, 10s or 1m.");
    }
  }
  return issues;
};

export const validateRoutingBalancerDraft = (
  config: JsonObject,
  group: JsonObject,
  index: number | null,
): RoutingDraftIssue[] => {
  const issues: RoutingDraftIssue[] = [];
  const root = "/route/balancers/" + (index ?? routingBalancers(config).length);
  const add = (field: string, message: string) =>
    issues.push({ pointer: root + "/" + field, message, severity: "error" });
  const tag = readString(group.tag).trim();
  const outbounds = routingOutbounds(config);
  if (!tag || tag !== group.tag || ["direct", "reject"].includes(tag) ||
      outbounds.some((outbound) => readString(outbound.tag) === tag) ||
      routingBalancers(config).some((other, position) => position !== index && readString(other.tag) === tag)) {
    add("tag", "Choose a unique group name distinct from outbound names.");
  }
  const explicit = routingGroupList(group.members);
  const prefixes = routingGroupList(group.selector);
  const resolved = routingGroupMembers(config, group);
  if (Boolean(explicit.length) === Boolean(prefixes.length) || !resolved.length ||
      prefixes.some((prefix) => !prefix.trim()) || new Set(explicit).size !== explicit.length) {
    add(prefixes.length ? "selector" : "members", "Use one membership method that selects at least one outbound, with no empty prefixes or duplicate members.");
  }
  const connectable = (name: string) => outbounds.some((outbound) =>
    readString(outbound.tag) === name && readString(outbound.type) === "vless");
  if (resolved.some((member) => !connectable(member))) {
    add(prefixes.length ? "selector" : "members", "Every group member must name a configured VLESS outbound.");
  }
  const fallback = readString(group.fallback);
  if (fallback && !connectable(fallback)) {
    add("fallback", "The backup must name a configured VLESS outbound.");
  }
  const strategy = readString(group.strategy) || "random";
  if (!(BALANCER_STRATEGIES as readonly string[]).includes(strategy)) {
    add("strategy", "Choose a supported balancing strategy.");
  } else if (strategy === "least_ping" || strategy === "least_load") {
    const observatory = asObject(asObject(config.route)?.observatory);
    const subjects = routingGroupList(observatory?.subject_selector ?? observatory?.subjectSelector);
    if (!resolved.some((member) => subjects.some((prefix) => prefix && member.startsWith(prefix)))) {
      add("strategy", "Enable health checks and monitor at least one member of this group.");
    }
    if (observatory) issues.push(...validateRoutingProbe(config));
  }
  if (group.settings != null && strategy !== "least_load") {
    add("settings", "Only the most stable strategy uses ranking settings.");
  }
  const ranking = asObject(group.settings);
  if (strategy === "least_load" && ranking) {
    if (ranking.expected !== undefined &&
        (typeof ranking.expected !== "number" || !Number.isSafeInteger(ranking.expected) || ranking.expected < 0)) {
      add("settings/expected", "Enter a whole member count of 0 or more.");
    }
    if (ranking.tolerance !== undefined &&
        (typeof ranking.tolerance !== "number" || !Number.isFinite(ranking.tolerance) || ranking.tolerance < 0 || ranking.tolerance > 1)) {
      add("settings/tolerance", "Enter a failure fraction between 0 and 1.");
    }
    const maxRtt = ranking.max_rtt ?? ranking.maxRTT;
    if (maxRtt !== undefined && maxRtt !== "" && maxRtt !== "0" &&
        (typeof maxRtt !== "string" || !routingDuration.test(maxRtt))) {
      add("settings/max_rtt", "Enter a duration such as 250ms or 1s, or leave it blank for no limit.");
    }
    if (Array.isArray(ranking.baselines) && ranking.baselines.some((value) => !positiveRoutingDuration(value))) {
      add("settings/baselines", "Enter positive durations, such as 50ms and 150ms.");
    }
    if (Array.isArray(ranking.costs) && ranking.costs.some((entry) => {
      const rule = asObject(entry);
      return !rule || !readString(rule.match).trim() ||
        (rule.regexp !== undefined && typeof rule.regexp !== "boolean") ||
        (rule.value !== undefined && (typeof rule.value !== "number" || !Number.isFinite(rule.value) || rule.value < 0));
    })) {
      add("settings/costs", "Each cost rule needs a match and an optional nonnegative value.");
    }
  }
  return issues;
};

/** Local structural/syntax checks for the visual editor before daemon validation. */
export const validateRoutingConfigDraft = (config: JsonObject): RoutingDraftIssue[] => {
  const issues: RoutingDraftIssue[] = [];
  const outbounds = routingOutbounds(config);
  const tags = new Set<string>();
  outbounds.forEach((outbound, index) => {
    const tag = readString(outbound.tag).trim();
    if (!tag) {
      issues.push({ pointer: "/outbounds/" + String(index) + "/tag", message: "Outbound tag is required.", severity: "error" });
    } else if (tags.has(tag)) {
      issues.push({ pointer: "/outbounds/" + String(index) + "/tag", message: 'Outbound tag "' + tag + '" is defined more than once.', severity: "error" });
    } else {
      tags.add(tag);
    }
    const port = outbound.server_port;
    if (port !== undefined && port !== null && (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535)) {
      issues.push({ pointer: "/outbounds/" + String(index) + "/server_port", message: "Port must be an integer between 1 and 65535.", severity: "error" });
    }
    const detour = readString(outbound.detour).trim();
    if (detour && detour === tag) {
      issues.push({ pointer: "/outbounds/" + String(index) + "/detour", message: "An outbound cannot dial through itself.", severity: "error" });
    }
  });
  const knownTag = (tag: string) => tag === "direct" || tag === "reject" || tags.has(tag);
  const balancers = routingBalancers(config);
  const knownBalancer = (tag: string) => balancers.some((group) => readString(group.tag) === tag);
  balancers.forEach((group, index) => issues.push(...validateRoutingBalancerDraft(config, group, index)
    .filter((issue) => !issue.pointer.startsWith("/route/observatory/"))));
  issues.push(...validateRoutingProbe(config));
  const rules = routingRules(config);
  rules.forEach((rule, index) => {
    const outbound = readString(rule.outbound).trim();
    const balancer = readString(rule.balancer).trim();
    if (balancer && (outbound || !knownBalancer(balancer))) {
      issues.push({
        pointer: "/route/rules/" + index + "/balancer", severity: "error",
        message: outbound ? "A rule must select either an outbound or a group." : "This rule refers to an undefined outbound group.",
      });
    }
    if (outbound && !knownTag(outbound)) {
      issues.push({ pointer: "/route/rules/" + String(index) + "/outbound", message: "Rule #" + String(index + 1) + ' references undefined outbound "' + outbound + '".', severity: "error" });
    }
    let hasMatcher = Boolean(readString(rule.network) || readString(rule.protocol) || routingGroupList(rule.inbound_tag).length);
    for (const field of ROUTING_RULE_LIST_FIELDS) {
      const raw = rule[field];
      const values = Array.isArray(raw)
        ? raw.filter((entry): entry is string => typeof entry === "string")
        : typeof raw === "string"
          ? [raw]
          : [];
      if (values.length > 0) hasMatcher = true;
      values.forEach((value, valueIndex) => {
        const error = validateRoutingFieldToken(field, value);
        if (error) {
          issues.push({
            pointer: "/route/rules/" + String(index) + "/" + field + "/" + String(valueIndex),
            message: "Rule #" + String(index + 1) + " " + field + ": " + error,
            severity: "error",
          });
        }
      });
    }
    if (rule.network !== undefined && rule.network !== "tcp" && rule.network !== "udp") {
      issues.push({ pointer: "/route/rules/" + String(index) + "/network", message: "Rule #" + String(index + 1) + " network must be tcp or udp.", severity: "error" });
    }
    if (typeof rule.protocol === "string" && rule.protocol.trim()) {
      const protocolError = validateRoutingProtocolToken(rule.protocol);
      if (protocolError) {
        issues.push({ pointer: "/route/rules/" + String(index) + "/protocol", message: "Rule #" + String(index + 1) + " protocol: " + protocolError, severity: "error" });
      }
    }
    if (!hasMatcher) {
      issues.push({ pointer: "/route/rules/" + String(index), message: "Rule #" + String(index + 1) + " has no matchers and matches everything.", severity: "warning" });
    }
  });
  const final = routingFinal(config).trim();
  const finalBalancer = routingFinalBalancer(config).trim();
  if (finalBalancer && (final || !knownBalancer(finalBalancer))) {
    issues.push({
      pointer: "/route/final_balancer", severity: "error",
      message: final ? "Choose either a final outbound or a final group." : "The final route refers to an undefined outbound group.",
    });
  }
  if (final && !knownTag(final)) {
    issues.push({ pointer: "/route/final", message: 'Final outbound references undefined outbound "' + final + '".', severity: "error" });
  }
  outbounds.forEach((outbound, index) => {
    const detour = readString(outbound.detour).trim();
    if (detour && !knownTag(detour)) {
      issues.push({ pointer: "/outbounds/" + String(index) + "/detour", message: 'Outbound "' + (readString(outbound.tag) || String(index + 1)) + '" dials through undefined outbound "' + detour + '".', severity: "error" });
    }
  });
  return issues;
};
