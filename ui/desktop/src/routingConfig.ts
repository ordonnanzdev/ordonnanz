/** Pure JSON routing-document editing helpers for Routing Core's visual editor. */

import {
  asObject,
  asObjectArray,
  cloneProfileConfig,
  outboundBaseFields,
  primaryOutbound,
  parseProfileJsonc,
  protocolFields,
  readString,
  tlsFields,
  transportFields,
  updateOutboundFieldValue,
  type JsonObject,
} from "./profileConfig";

export const ROUTING_RULE_LIST_FIELDS = [
  "domain",
  "domain_suffix",
  "domain_keyword",
  "domain_regex",
  "ip_cidr",
  "geoip",
  "geosite",
  "process_name",
] as const;

export type RoutingRuleListField = (typeof ROUTING_RULE_LIST_FIELDS)[number];

export const parseRoutingConfig = (source: string): JsonObject | null => {
  if (!source.trim()) return null;
  try {
    return parseProfileJsonc(source);
  } catch {
    return null;
  }
};

export const serializeRoutingConfig = (config: JsonObject): string =>
  JSON.stringify(config, null, 2) + "\n";

export const createEmptyRoutingConfig = (): JsonObject => ({
  config_version: 1,
  outbounds: [],
  route: { rules: [], final: "direct" },
});

export const normalizedRoutingConfig = (config: JsonObject): JsonObject => {
  const next = cloneProfileConfig(config);
  if (next.config_version === undefined) next.config_version = 1;
  if (!Array.isArray(next.outbounds)) next.outbounds = [];
  const route = asObject(next.route) ?? {};
  if (!Array.isArray(route.rules)) route.rules = [];
  next.route = route;
  return next;
};

export const routingOutbounds = (config: JsonObject): JsonObject[] =>
  asObjectArray(config.outbounds);

export const routingRules = (config: JsonObject): JsonObject[] =>
  asObjectArray(asObject(config.route)?.rules);

export const routingFinal = (config: JsonObject): string =>
  readString(asObject(config.route)?.final);

export const routingBalancers = (config: JsonObject): JsonObject[] =>
  asObjectArray(asObject(config.route)?.balancers);

export const routingFinalBalancer = (config: JsonObject): string =>
  readString(asObject(config.route)?.final_balancer);

export const routingRuleTarget = (rule: JsonObject): string =>
  readString(rule.balancer) || readString(rule.outbound);

export const routingFinalTarget = (config: JsonObject): string =>
  routingFinalBalancer(config) || routingFinal(config);

export const BALANCER_STRATEGIES = ["random", "round_robin", "least_ping", "least_load"] as const;

export const routingGroupList = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];

export const routingGroupMembers = (config: JsonObject, group: JsonObject): string[] => {
  const prefixes = routingGroupList(group.selector);
  return prefixes.length === 0
    ? routingGroupList(group.members)
    : routingOutbounds(config).map((outbound) => readString(outbound.tag))
        .filter((tag) => prefixes.some((prefix) => prefix && tag.startsWith(prefix)));
};

export const routingGroupsUsingOutbound = (config: JsonObject, tag: string): string[] =>
  routingBalancers(config)
    .filter((group) => routingGroupMembers(config, group).includes(tag) || readString(group.fallback) === tag)
    .map((group) => readString(group.tag));

export const routingGroupIsUsed = (config: JsonObject, tag: string): boolean =>
  routingFinalBalancer(config) === tag || routingRules(config).some((rule) => readString(rule.balancer) === tag);

export const createRoutingBalancerDraft = (config: JsonObject): JsonObject => ({
  tag: uniqueRoutingOutboundTag(config, "pool"),
  members: [],
  strategy: "round_robin",
});

/** Add single-outbound profiles to a draft and use a new group as its final target. */
export const buildBalancedProfile = (
  config: JsonObject,
  sources: readonly JsonObject[],
  includePrimary: boolean,
): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const outbounds = routingOutbounds(next);
  const members: string[] = [];
  const usable = (outbound: JsonObject | undefined): outbound is JsonObject => {
    if (!outbound || readString(outbound.type) !== "vless") return false;
    const detour = readString(outbound.detour);
    const tag = readString(outbound.tag);
    return (!detour || detour === "direct") && Boolean(tag) && !["direct", "reject"].includes(tag) &&
      Boolean(readString(outbound.server)) && Number.isInteger(outbound.server_port) &&
      Number(outbound.server_port) >= 1 && Number(outbound.server_port) <= 65535 &&
      Boolean(readString(outbound.uuid));
  };
  if (includePrimary) {
    const current = primaryOutbound(next) ?? undefined;
    if (!usable(current)) throw new Error("Complete the current VLESS outbound before including it.");
    members.push(readString(current.tag));
  }
  for (const source of sources) {
    const imported = routingOutbounds(source);
    if (imported.length !== 1 || !usable(imported[0])) {
      throw new Error("Each selected profile needs one complete VLESS outbound without an outbound chain.");
    }
    const copy = cloneProfileConfig(imported[0]);
    copy.tag = uniqueRoutingOutboundTag(next, readString(copy.tag));
    outbounds.push(copy);
    next.outbounds = outbounds;
    members.push(readString(copy.tag));
  }
  if (members.length < 2) throw new Error("Choose at least two outbounds for the new group.");
  const group: JsonObject = { ...createRoutingBalancerDraft(next), members };
  return setRoutingFinalBalancer(saveRoutingBalancer(next, group, null), readString(group.tag));
};

export const saveRoutingBalancer = (config: JsonObject, draft: JsonObject, index: number | null): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const route = asObject(next.route) ?? {};
  const groups = routingBalancers(next);
  const stored = cloneProfileConfig(draft);
  const tag = readString(draft.tag).trim();
  if (!tag || groups.some((group, i) => i !== index && readString(group.tag) === tag) ||
      tag === "direct" || tag === "reject" || routingOutbounds(config).some((outbound) => readString(outbound.tag) === tag)) return next;
  stored.tag = tag;
  if (index === null) {
    groups.push(stored);
  } else if (index >= 0 && index < groups.length) {
    const previous = readString(groups[index].tag);
    groups[index] = stored;
    if (previous && previous !== tag) {
      if (readString(route.final_balancer) === previous) route.final_balancer = tag;
      for (const rule of routingRules(next)) {
        if (readString(rule.balancer) === previous) rule.balancer = tag;
      }
    }
  } else {
    return next;
  }
  route.balancers = groups;
  next.route = route;
  return next;
};

export const removeRoutingBalancer = (config: JsonObject, index: number): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const route = asObject(next.route) ?? {};
  const groups = routingBalancers(next);
  const group = groups[index];
  if (!group || routingGroupIsUsed(next, readString(group.tag))) return next;
  groups.splice(index, 1);
  if (groups.length) route.balancers = groups;
  else delete route.balancers;
  return next;
};

const renameGroupMember = (config: JsonObject, previous: string, tag: string) => {
  for (const group of routingBalancers(config)) {
    if (Array.isArray(group.members)) {
      group.members = group.members.map((member) => member === previous ? tag : member);
    }
    if (readString(group.fallback) === previous) group.fallback = tag;
  }
};

export const parseRuleListValue = (raw: string): string[] =>
  raw
    .split(/[\n,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);

export const formatRuleListValue = (rule: JsonObject, key: RoutingRuleListField): string => {
  const value = rule[key];
  return Array.isArray(value)
    ? value.filter((entry): entry is string => typeof entry === "string").join(", ")
    : typeof value === "string"
      ? value
      : "";
};

const uniqueTag = (existing: string[], base: string): string => {
  if (!existing.includes(base)) return base;
  let index = 2;
  while (existing.includes(base + "-" + String(index))) index += 1;
  return base + "-" + String(index);
};

export const addRoutingOutbound = (config: JsonObject, kind = "vless"): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const outbounds = routingOutbounds(next);
  const tag = uniqueRoutingOutboundTag(next, kind === "vless" ? "proxy" : kind);
  outbounds.push({ type: kind, tag });
  next.outbounds = outbounds;
  const route = asObject(next.route) ?? {};
  if (!readString(route.final) && !readString(route.final_balancer)) route.final = tag;
  next.route = route;
  return next;
};

export const removeRoutingOutbound = (config: JsonObject, index: number): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const outbounds = routingOutbounds(next);
  if (index < 0 || index >= outbounds.length) return next;
  const removed = readString(outbounds[index].tag);
  if (routingGroupsUsingOutbound(next, removed).length > 0) return next;
  outbounds.splice(index, 1);
  next.outbounds = outbounds;
  const remainingCustom = outbounds
    .map((outbound) => readString(outbound.tag))
    .find((tag) => tag && tag !== "direct" && tag !== "reject");
  const fallback = remainingCustom ?? "direct";
  const route = asObject(next.route) ?? {};
  if (readString(route.final) === removed) route.final = fallback;
  const rules = asObjectArray(route.rules);
  for (const rule of rules) {
    if (readString(rule.outbound) === removed) rule.outbound = "direct";
  }
  route.rules = rules;
  next.route = route;
  for (const outbound of outbounds) {
    if (readString(outbound.detour) === removed) delete outbound.detour;
  }
  return next;
};

export const renameRoutingOutbound = (
  config: JsonObject,
  index: number,
  rawTag: string,
): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const outbounds = routingOutbounds(next);
  if (index < 0 || index >= outbounds.length) return next;
  const tag = rawTag.trim();
  if (!tag) return next;
  const previous = readString(outbounds[index].tag);
  if (!previous || previous === tag) return next;
  if (validateRoutingOutboundTag(next, { tag }, index)) {
    return next;
  }
  outbounds[index].tag = tag;
  next.outbounds = outbounds;
  const route = asObject(next.route) ?? {};
  if (readString(route.final) === previous) route.final = tag;
  renameGroupMember(next, previous, tag);
  const rules = asObjectArray(route.rules);
  for (const rule of rules) {
    if (readString(rule.outbound) === previous) rule.outbound = tag;
  }
  route.rules = rules;
  next.route = route;
  for (const outbound of outbounds) {
    if (readString(outbound.detour) === previous) outbound.detour = tag;
  }
  return next;
};

export const updateRoutingOutbound = (
  config: JsonObject,
  index: number,
  fieldKey: string,
  value: string,
): JsonObject => {
  if (fieldKey === "tag") return renameRoutingOutbound(config, index, value);
  const next = normalizedRoutingConfig(config);
  const outbound = routingOutbounds(next)[index];
  if (!outbound) return next;
  const fields = [
    ...outboundBaseFields(),
    ...protocolFields(readString(outbound.type), outbound),
    ...tlsFields(outbound),
    ...transportFields(outbound),
  ];
  const field = fields.find((entry) => entry.key === fieldKey);
  if (field) {
    updateOutboundFieldValue(outbound, field, value);
    return next;
  }
  if (value.trim()) outbound[fieldKey] = value.trim();
  else delete outbound[fieldKey];
  return next;
};

export const addRoutingRule = (config: JsonObject): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const route = asObject(next.route) ?? {};
  const rules = asObjectArray(route.rules);
  const tags = routingOutbounds(next).map((outbound) => readString(outbound.tag)).filter(Boolean);
  const defaultOutbound =
    tags.find((tag) => tag !== "direct" && tag !== "reject") ?? routingFinal(next) ?? "direct";
  const group = routingFinalBalancer(next);
  rules.push(group ? { balancer: group } : { outbound: defaultOutbound || "direct" });
  route.rules = rules;
  next.route = route;
  return next;
};

export const removeRoutingRule = (config: JsonObject, index: number): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const route = asObject(next.route) ?? {};
  const rules = asObjectArray(route.rules);
  if (index < 0 || index >= rules.length) return next;
  rules.splice(index, 1);
  route.rules = rules;
  next.route = route;
  return next;
};

export const moveRoutingRule = (
  config: JsonObject,
  index: number,
  direction: -1 | 1,
): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const route = asObject(next.route) ?? {};
  const rules = asObjectArray(route.rules);
  const target = index + direction;
  if (index < 0 || index >= rules.length || target < 0 || target >= rules.length) return next;
  const [entry] = rules.splice(index, 1);
  rules.splice(target, 0, entry);
  route.rules = rules;
  next.route = route;
  return next;
};

export const setRoutingRuleOutbound = (
  config: JsonObject,
  index: number,
  outbound: string,
): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const rules = routingRules(next);
  const rule = rules[index];
  if (!rule) return next;
  delete rule.balancer;
  if (outbound.trim()) rule.outbound = outbound.trim();
  else delete rule.outbound;
  return next;
};

export const setRoutingRuleBalancer = (config: JsonObject, index: number, tag: string): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const rule = routingRules(next)[index];
  if (!rule) return next;
  delete rule.outbound;
  if (tag.trim()) rule.balancer = tag.trim();
  else delete rule.balancer;
  return next;
};

export const updateRoutingRuleField = (
  config: JsonObject,
  index: number,
  key: string,
  rawValue: string,
): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const rules = routingRules(next);
  const rule = rules[index];
  if (!rule) return next;
  if (key === "outbound") {
    delete rule.balancer;
    if (rawValue.trim()) rule.outbound = rawValue.trim();
    else delete rule.outbound;
    return next;
  }
  if (key === "network") {
    if (rawValue === "tcp" || rawValue === "udp") rule.network = rawValue;
    else delete rule.network;
    return next;
  }
  if (key === "protocol") {
    if (rawValue.trim()) rule.protocol = rawValue.trim();
    else delete rule.protocol;
    return next;
  }
  if ((ROUTING_RULE_LIST_FIELDS as readonly string[]).includes(key)) {
    const entries = parseRuleListValue(rawValue);
    if (entries.length > 0) rule[key] = entries;
    else delete rule[key];
  }
  return next;
};

export const setRoutingFinal = (config: JsonObject, value: string): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const route = asObject(next.route) ?? {};
  delete route.final_balancer;
  if (value.trim()) route.final = value.trim();
  else delete route.final;
  next.route = route;
  return next;
};

export const setRoutingFinalBalancer = (config: JsonObject, tag: string): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const route = asObject(next.route) ?? {};
  delete route.final;
  if (tag.trim()) route.final_balancer = tag.trim();
  else delete route.final_balancer;
  return next;
};

export const uniqueRoutingOutboundTag = (
  config: JsonObject,
  base: string,
  excludeTag = "",
): string => {
  const existing = [...routingOutbounds(config), ...routingBalancers(config)]
    .map((outbound) => readString(outbound.tag))
    .filter((tag) => Boolean(tag) && tag !== excludeTag);
  return uniqueTag(existing, base);
};

export const createRoutingOutboundDraft = (config: JsonObject, kind = "vless"): JsonObject => ({
  type: kind,
  tag: uniqueRoutingOutboundTag(config, kind === "vless" ? "proxy" : kind),
});

export type RoutingOutboundRuleInput = Partial<Record<RoutingRuleListField, string[]>> & {
  network?: "tcp" | "udp" | "";
};

export const ROUTING_OUTBOUND_RULE_FIELDS = [
  "domain",
  "domain_suffix",
  "ip_cidr",
  "geoip",
  "geosite",
] as const satisfies readonly RoutingRuleListField[];

export interface SaveRoutingOutboundOptions {
  /** Existing outbound index to replace, or `null` when adding a new one. */
  index: number | null;
  /** Point the route's final fallback at this outbound. */
  makeFinal: boolean;
  /** Optional rule appended at the end of the routing rules list. */
  rule: RoutingOutboundRuleInput | null;
}

export const validateRoutingOutboundTag = (
  config: JsonObject,
  draft: JsonObject,
  editingIndex: number | null,
): string | null => {
  const tag = readString(draft.tag).trim();
  if (!tag) return "Enter a name (tag) for this outbound so rules can refer to it.";
  if (tag === "direct" || tag === "reject") {
    return "direct and reject are built-in outbounds; choose another name.";
  }
  const duplicate = routingOutbounds(config).some(
    (outbound, index) => index !== editingIndex && readString(outbound.tag) === tag,
  );
  if (duplicate) return 'Another outbound already uses "' + tag + '". Choose a different name.';
  if (routingBalancers(config).some((group) => readString(group.tag) === tag)) {
    return "An outbound group already uses this name.";
  }
  if (editingIndex !== null) {
    const previous = readString(routingOutbounds(config)[editingIndex]?.tag);
    if (previous && previous !== tag && routingBalancers(config).some((group) => {
      const prefixes = routingGroupList(group.selector);
      return prefixes.some((prefix) => previous.startsWith(prefix)) !== prefixes.some((prefix) => tag.startsWith(prefix));
    })) {
      return "Update the affected group selectors before renaming this outbound.";
    }
  }
  return null;
};

export const routingOutboundRuleHasMatchers = (rule: RoutingOutboundRuleInput): boolean =>
  Boolean(rule.network) ||
  ROUTING_OUTBOUND_RULE_FIELDS.some((field) => (rule[field]?.length ?? 0) > 0);

export const saveRoutingOutbound = (
  config: JsonObject,
  draft: JsonObject,
  options: SaveRoutingOutboundOptions,
): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const outbounds = routingOutbounds(next);
  const tag = readString(draft.tag).trim();
  if (!tag || validateRoutingOutboundTag(next, draft, options.index)) return next;
  const stored = cloneProfileConfig(draft);
  stored.tag = tag;
  let previous = "";
  if (options.index === null) {
    outbounds.push(stored);
  } else if (options.index >= 0 && options.index < outbounds.length) {
    previous = readString(outbounds[options.index].tag);
    outbounds[options.index] = stored;
  } else {
    return next;
  }
  next.outbounds = outbounds;
  const route = asObject(next.route) ?? {};
  const rules = asObjectArray(route.rules);
  if (previous && previous !== tag) {
    if (readString(route.final) === previous) route.final = tag;
    renameGroupMember(next, previous, tag);
    for (const rule of rules) {
      if (readString(rule.outbound) === previous) rule.outbound = tag;
    }
    outbounds.forEach((outbound, index) => {
      if (index !== options.index && readString(outbound.detour) === previous) {
        outbound.detour = tag;
      }
    });
  }
  if (options.makeFinal) {
    delete route.final_balancer;
    route.final = tag;
  }
  if (options.rule && routingOutboundRuleHasMatchers(options.rule)) {
    const rule: JsonObject = {};
    for (const field of ROUTING_OUTBOUND_RULE_FIELDS) {
      const values = (options.rule[field] ?? []).map((entry) => entry.trim()).filter(Boolean);
      if (values.length > 0) rule[field] = values;
    }
    const network = options.rule.network;
    if (network === "tcp" || network === "udp") rule.network = network;
    rule.outbound = tag;
    rules.push(rule);
  }
  route.rules = rules;
  next.route = route;
  return next;
};

export interface RoutingOutboundUsage {
  ruleIndexes: number[];
  isFinal: boolean;
}

export const routingOutboundUsage = (config: JsonObject, tag: string): RoutingOutboundUsage => {
  const ruleIndexes: number[] = [];
  routingRules(config).forEach((rule, index) => {
    if (readString(rule.outbound) === tag) ruleIndexes.push(index);
  });
  return { ruleIndexes, isFinal: routingFinal(config) === tag };
};

export interface RoutingProxyHealth {
  /** Custom outbound tags that are not the built-in `direct`/`reject` paths. */
  proxyTags: string[];
  hasProxyOutbound: boolean;
  /** Effective final fallback tag; an empty final falls back to `direct`. */
  final: string;
  finalIsDirect: boolean;
  /** True when unmatched traffic is not routed through a proxy outbound. */
  needsAttention: boolean;
}

export const routingProxyHealth = (config: JsonObject): RoutingProxyHealth => {
  const proxyTags = routingOutbounds(config)
    .map((outbound) => readString(outbound.tag).trim())
    .filter((tag) => Boolean(tag) && tag !== "direct" && tag !== "reject");
  const final = routingFinalTarget(config).trim() || "direct";
  const finalIsDirect = final === "direct";
  return {
    proxyTags,
    hasProxyOutbound: proxyTags.length > 0,
    final,
    finalIsDirect,
    needsAttention: proxyTags.length === 0 || finalIsDirect,
  };
};

export interface OptimizerDirectDomain {
  host: string;
  subdomains?: boolean;
}

const normalizedDirectHost = (value: string) => value.trim().toLowerCase().replace(/^\.+/, "");

/** Add direct routing rules for domains saved separately by Optimizer, skipping covered hosts. */
export const addOptimizerDirectRules = (
  config: JsonObject,
  domains: readonly OptimizerDirectDomain[] = [],
): JsonObject => {
  if (domains.length === 0) return config;
  const next = normalizedRoutingConfig(config);
  const route = asObject(next.route) ?? {};
  const rules = asObjectArray(route.rules);
  for (const domain of domains) {
    const host = normalizedDirectHost(domain.host ?? "");
    if (!host) continue;
    const subdomains = Boolean(domain.subdomains);
    const covered = rules.some((rule) => {
      if (readString(rule.outbound) !== "direct") return false;
      const exact = routingGroupList(rule.domain).map(normalizedDirectHost);
      const suffixes = routingGroupList(rule.domain_suffix).map(normalizedDirectHost);
      const suffixCovered = suffixes.some(
        (suffix) => suffix !== "" && (host === suffix || host.endsWith("." + suffix)),
      );
      return suffixCovered || (!subdomains && exact.includes(host));
    });
    if (covered) continue;
    rules.push(
      subdomains
        ? { domain_suffix: [host], outbound: "direct" }
        : { domain: [host], outbound: "direct" },
    );
  }
  route.rules = rules;
  next.route = route;
  return next;
};

/**
 * Restore a normal proxy fallback while preserving existing outbounds, custom rules and
 * bypass rules (for example Bypass Iran). Adds a `vless` proxy outbound only when none
 * exists, points rules that reference a missing outbound tag at the chosen proxy tag, and
 * makes that proxy the final fallback. Domains saved separately by Optimizer are added as
 * direct rules so resetting routing does not drop them.
 */
export const resetRoutingToDefault = (
  config: JsonObject,
  optimizerDomains: readonly OptimizerDirectDomain[] = [],
): JsonObject => {
  const next = normalizedRoutingConfig(config);
  const outbounds = routingOutbounds(next);
  const proxyTags = outbounds
    .map((outbound) => readString(outbound.tag).trim())
    .filter((tag) => Boolean(tag) && tag !== "direct" && tag !== "reject");
  const currentFinal = routingFinal(next).trim();
  let proxyTag =
    currentFinal && proxyTags.includes(currentFinal)
      ? currentFinal
      : proxyTags.includes("proxy")
        ? "proxy"
        : proxyTags[0] ?? "";
  if (!proxyTag) {
    proxyTag = uniqueTag(
      outbounds.map((outbound) => readString(outbound.tag)).filter(Boolean),
      "proxy",
    );
    outbounds.push({ type: "vless", tag: proxyTag });
    next.outbounds = outbounds;
  }
  const route = asObject(next.route) ?? {};
  delete route.final_balancer;
  route.final = proxyTag;
  const tags = new Set(outbounds.map((outbound) => readString(outbound.tag)).filter(Boolean));
  const rules = asObjectArray(route.rules);
  for (const rule of rules) {
    const outbound = readString(rule.outbound).trim();
    if (!outbound || outbound === "direct" || outbound === "reject" || tags.has(outbound)) {
      continue;
    }
    rule.outbound = proxyTag;
  }
  route.rules = rules;
  next.route = route;
  return addOptimizerDirectRules(next, optimizerDomains);
};
