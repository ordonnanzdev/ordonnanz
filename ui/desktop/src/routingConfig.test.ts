import { describe, expect, it } from "vitest";
import {
  addOptimizerDirectRules,
  addRoutingOutbound,
  addRoutingRule,
  buildBalancedProfile,
  createEmptyRoutingConfig,
  createRoutingOutboundDraft,
  formatRuleListValue,
  moveRoutingRule,
  parseRoutingConfig,
  parseRuleListValue,
  removeRoutingOutbound,
  removeRoutingBalancer,
  removeRoutingRule,
  renameRoutingOutbound,
  resetRoutingToDefault,
  routingFinal,
  routingFinalBalancer,
  routingBalancers,
  routingOutboundUsage,
  routingOutbounds,
  routingProxyHealth,
  routingRules,
  saveRoutingOutbound,
  saveRoutingBalancer,
  serializeRoutingConfig,
  setRoutingFinal,
  setRoutingFinalBalancer,
  setRoutingRuleBalancer,
  setRoutingRuleOutbound,
  uniqueRoutingOutboundTag,
  updateRoutingOutbound,
  updateRoutingRuleField,
  validateRoutingOutboundTag,
} from "./routingConfig";

const baseSource = JSON.stringify({
  config_version: 1,
  outbounds: [
    { type: "vless", tag: "proxy", server: "edge.example.com", server_port: 443, uuid: "00112233-4455-6677-8899-aabbccddeeff" },
    { type: "trojan", tag: "backup", server: "backup.example.com", server_port: 443 },
  ],
  route: {
    rules: [
      { domain_suffix: [".ir"], outbound: "direct" },
      { ip_cidr: ["10.0.0.0/8"], outbound: "proxy" },
    ],
    final: "proxy",
  },
  unknown_future_field: { keep: true },
});

describe("routing config visual editing helpers", () => {
  it("combines three profiles into a final group without changing the source profiles or rules", () => {
    const current = parseRoutingConfig(baseSource) ?? {};
    const source = (server: string) => ({
      outbounds: [{ type: "vless", tag: "proxy", server, server_port: 443, uuid: "00000000-0000-4000-8000-000000000001" }],
    });
    const east = source("east.example.test");
    const west = source("west.example.test");
    const draft = buildBalancedProfile(current, [east, west], true);
    expect(routingBalancers(draft)).toEqual([
      { tag: "pool", strategy: "round_robin", members: ["proxy", "proxy-2", "proxy-3"] },
    ]);
    expect(routingFinalBalancer(draft)).toBe("pool");
    expect(routingFinal(draft)).toBe("");
    expect(routingRules(draft)).toEqual(routingRules(current));
    expect(routingOutbounds(draft).map((outbound) => outbound.server)).toEqual([
      "edge.example.com", "backup.example.com", "east.example.test", "west.example.test",
    ]);
    expect(east.outbounds[0].tag).toBe("proxy");
    expect(() => buildBalancedProfile(current, [source("")], true)).toThrow("one complete VLESS outbound");
    expect(routingOutbounds(current)).toHaveLength(2);
  });
  it("keeps group and concrete targets exclusive and updates dependent rules on group rename", () => {
    const config = parseRoutingConfig(baseSource) ?? {};
    const group = { tag: "pool", members: ["proxy"], strategy: "round_robin" };
    const routed = setRoutingFinalBalancer(
      setRoutingRuleBalancer(saveRoutingBalancer(config, group, null), 1, "pool"),
      "pool",
    );
    expect(routingFinal(routed)).toBe("");
    expect(routingRules(routed)[1]).toEqual({ ip_cidr: ["10.0.0.0/8"], balancer: "pool" });
    expect(removeRoutingBalancer(routed, 0)).toEqual(routed);

    const renamed = saveRoutingBalancer(routed, { ...group, tag: "new-pool" }, 0);
    expect(routingFinalBalancer(renamed)).toBe("new-pool");
    expect(routingRules(renamed)[1].balancer).toBe("new-pool");
    const concrete = setRoutingFinal(setRoutingRuleOutbound(renamed, 1, "proxy"), "proxy");
    expect(routingFinalBalancer(concrete)).toBe("");
    expect(routingRules(concrete)[1].balancer).toBeUndefined();
    expect(routingBalancers(removeRoutingBalancer(concrete, 0))).toEqual([]);
  });

  it("preserves group member and backup references when editing an outbound", () => {
    const config = parseRoutingConfig(baseSource) ?? {};
    const grouped = saveRoutingBalancer(config, { tag: "pool", members: ["proxy"], fallback: "proxy" }, null);
    expect(removeRoutingOutbound(grouped, 0)).toEqual(grouped);
    const renamed = renameRoutingOutbound(grouped, 0, "east");
    expect(routingBalancers(renamed)[0]).toMatchObject({ members: ["east"], fallback: "east" });
    const selected = saveRoutingBalancer(renamed, { tag: "pool", selector: ["east"] }, 0);
    expect(renameRoutingOutbound(selected, 0, "west")).toEqual(selected);
    expect(renameRoutingOutbound(selected, 0, "east-canary")).not.toEqual(selected);
  });
  it("parses JSONC comments and trailing commas and serializes round-trip", () => {
    const parsed = parseRoutingConfig("{ // comment\n \"config_version\": 1, \"route\": { \"rules\": [], }, }");
    expect(parsed).toEqual({ config_version: 1, route: { rules: [] } });
    expect(parseRoutingConfig("")).toBeNull();
    expect(parseRoutingConfig("{ broken")).toBeNull();
    const roundTrip = parseRoutingConfig(serializeRoutingConfig(parseRoutingConfig(baseSource) ?? {}));
    expect(roundTrip).toBeTruthy();
    expect(roundTrip?.unknown_future_field).toEqual({ keep: true });
  });

  it("adds, edits, renames and removes outbounds while keeping references consistent", () => {
    const empty = createEmptyRoutingConfig();
    const added = addRoutingOutbound(empty, "vless");
    expect(routingOutbounds(added).map((outbound) => outbound.tag)).toEqual(["proxy"]);
    expect(routingFinal(added)).toBe("direct");
    const second = addRoutingOutbound(added, "vless");
    expect(routingOutbounds(second).map((outbound) => outbound.tag)).toEqual(["proxy", "proxy-2"]);

    const withServer = updateRoutingOutbound(second, 0, "server", "edge.example.com");
    expect(routingOutbounds(withServer)[0].server).toBe("edge.example.com");
    const withType = updateRoutingOutbound(withServer, 0, "type", "trojan");
    expect(routingOutbounds(withType)[0].type).toBe("trojan");
    const withReality = updateRoutingOutbound(withType, 0, "security", "reality");
    expect(routingOutbounds(withReality)[0].tls).toMatchObject({ reality: {} });
    const withKey = updateRoutingOutbound(withReality, 0, "public_key", "pub");
    expect(routingOutbounds(withKey)[0].tls).toMatchObject({ reality: { public_key: "pub" } });
    const withTransport = updateRoutingOutbound(withKey, 0, "transport_type", "xhttp");
    expect(routingOutbounds(withTransport)[0].transport).toMatchObject({ type: "xhttp" });
    const withPath = updateRoutingOutbound(withTransport, 0, "path", "/stream");
    expect(routingOutbounds(withPath)[0].transport).toMatchObject({ type: "xhttp", path: "/stream" });

    const withRule = addRoutingRule(withPath);
    const rule = routingRules(withRule)[0];
    expect(rule.outbound).toBe("proxy");
    const refs = setRoutingRuleOutbound(setRoutingFinal(withRule, "proxy"), 0, "proxy");
    expect(routingFinal(refs)).toBe("proxy");
    const renamed = renameRoutingOutbound(refs, 0, "main");
    expect(routingOutbounds(renamed).map((outbound) => outbound.tag)).toEqual(["main", "proxy-2"]);
    expect(routingRules(renamed)[0].outbound).toBe("main");
    expect(routingFinal(renamed)).toBe("main");
    const duplicateRename = renameRoutingOutbound(renamed, 0, "proxy-2");
    expect(routingOutbounds(duplicateRename).map((outbound) => outbound.tag)).toEqual(["main", "proxy-2"]);
    const blankRename = renameRoutingOutbound(renamed, 0, "  ");
    expect(routingOutbounds(blankRename).map((outbound) => outbound.tag)).toEqual(["main", "proxy-2"]);

    const removed = removeRoutingOutbound(renamed, 0);
    expect(routingOutbounds(removed).map((outbound) => outbound.tag)).toEqual(["proxy-2"]);
    expect(routingFinal(removed)).toBe("proxy-2");
    expect(routingRules(removed)[0].outbound).toBe("direct");
  });

  it("edits all rule match fields, ordering and final fallback", () => {
    const parsed = parseRoutingConfig(baseSource) ?? {};
    expect(routingRules(parsed)).toHaveLength(2);
    const suffixRule = updateRoutingRuleField(parsed, 0, "domain_suffix", "ir, .example\n.local");
    expect(formatRuleListValue(routingRules(suffixRule)[0], "domain_suffix")).toBe("ir, .example, .local");
    const domainRule = updateRoutingRuleField(suffixRule, 0, "domain", "example.com");
    const keywordRule = updateRoutingRuleField(domainRule, 0, "domain_keyword", "video");
    const regexRule = updateRoutingRuleField(keywordRule, 0, "domain_regex", ".*");
    const cidrRule = updateRoutingRuleField(regexRule, 1, "ip_cidr", "203.0.113.0/24");
    const geoRule = updateRoutingRuleField(cidrRule, 1, "geoip", "ir");
    const siteRule = updateRoutingRuleField(geoRule, 1, "geosite", "category-ads-all");
    const processRule = updateRoutingRuleField(siteRule, 1, "process_name", "ExampleBrowser");
    const networkRule = updateRoutingRuleField(processRule, 1, "network", "udp");
    const protocolRule = updateRoutingRuleField(networkRule, 1, "protocol", "quic");
    const rule = routingRules(protocolRule)[1];
    expect(rule).toMatchObject({
      ip_cidr: ["203.0.113.0/24"],
      geoip: ["ir"],
      geosite: ["category-ads-all"],
      process_name: ["ExampleBrowser"],
      network: "udp",
      protocol: "quic",
    });
    expect(routingRules(protocolRule)[0]).toMatchObject({
      domain: ["example.com"],
      domain_keyword: ["video"],
      domain_regex: [".*"],
    });
    expect(parseRuleListValue(" a, b\nc ")).toEqual(["a", "b", "c"]);

    const moved = moveRoutingRule(parsed, 0, 1);
    expect(routingRules(moved).map((entry) => entry.outbound)).toEqual(["proxy", "direct"]);
    const removedRule = removeRoutingRule(moved, 0);
    expect(routingRules(removedRule)).toHaveLength(1);
    const finalChanged = setRoutingFinal(removedRule, "reject");
    expect(routingFinal(finalChanged)).toBe("reject");
    const finalCleared = setRoutingFinal(finalChanged, "");
    expect(routingFinal(finalCleared)).toBe("");
    const networkCleared = updateRoutingRuleField(
      setRoutingRuleOutbound(finalCleared, 0, "proxy"),
      0,
      "network",
      "",
    );
    expect(routingRules(networkCleared)[0].network).toBeUndefined();
  });

  it("creates, validates and saves outbound drafts with optional fallback and rule", () => {
    const empty = createEmptyRoutingConfig();
    expect(createRoutingOutboundDraft(empty)).toEqual({ type: "vless", tag: "proxy" });
    expect(uniqueRoutingOutboundTag(parseRoutingConfig(baseSource) ?? {}, "proxy")).toBe("proxy-2");
    const draft = createRoutingOutboundDraft(parseRoutingConfig(baseSource) ?? {});
    expect(draft.tag).toBe("proxy-2");

    const editing = parseRoutingConfig(baseSource) ?? {};
    expect(validateRoutingOutboundTag(editing, { tag: "" }, null)).toContain("Enter a name");
    expect(validateRoutingOutboundTag(editing, { tag: "direct" }, null)).toContain("built-in");
    expect(validateRoutingOutboundTag(editing, { tag: "proxy" }, null)).toContain("already uses");
    expect(validateRoutingOutboundTag(editing, { tag: "proxy" }, 0)).toBeNull();

    const saved = saveRoutingOutbound(
      empty,
      { type: "vless", tag: "proxy", server: "edge.example.com", server_port: 443 },
      {
        index: null,
        makeFinal: true,
        rule: {
          domain_suffix: [".ir", " .example "],
          ip_cidr: ["203.0.113.0/24"],
          network: "tcp",
        },
      },
    );
    expect(routingOutbounds(saved)).toHaveLength(1);
    expect(routingOutbounds(saved)[0].server).toBe("edge.example.com");
    expect(routingFinal(saved)).toBe("proxy");
    expect(routingRules(saved)).toEqual([
      {
        domain_suffix: [".ir", ".example"],
        ip_cidr: ["203.0.113.0/24"],
        network: "tcp",
        outbound: "proxy",
      },
    ]);
    expect(routingOutboundUsage(saved, "proxy")).toEqual({ ruleIndexes: [0], isFinal: true });
    expect(routingOutboundUsage(saved, "other")).toEqual({ ruleIndexes: [], isFinal: false });

    const renamed = saveRoutingOutbound(
      saved,
      { type: "vless", tag: "main", server: "edge.example.com", server_port: 443 },
      { index: 0, makeFinal: false, rule: null },
    );
    expect(routingOutbounds(renamed)[0].tag).toBe("main");
    expect(routingRules(renamed)[0].outbound).toBe("main");
    expect(routingFinal(renamed)).toBe("main");

    const unchanged = saveRoutingOutbound(saved, { type: "vless", tag: "proxy" }, {
      index: 5,
      makeFinal: true,
      rule: null,
    });
    expect(unchanged).toEqual(saved);

    const noMatcherRule = saveRoutingOutbound(saved, { type: "vless", tag: "proxy-2" }, {
      index: null,
      makeFinal: false,
      rule: { domain_suffix: [], network: "" },
    });
    expect(routingRules(noMatcherRule)).toHaveLength(1);
  });

  it("warns when no proxy outbound exists or the final fallback is direct", () => {
    const empty = createEmptyRoutingConfig();
    expect(routingProxyHealth(empty)).toEqual({
      proxyTags: [],
      hasProxyOutbound: false,
      final: "direct",
      finalIsDirect: true,
      needsAttention: true,
    });

    const parsed = parseRoutingConfig(baseSource) ?? {};
    expect(routingProxyHealth(parsed)).toMatchObject({
      proxyTags: ["proxy", "backup"],
      hasProxyOutbound: true,
      final: "proxy",
      finalIsDirect: false,
      needsAttention: false,
    });
    const directFinal = setRoutingFinal(parsed, "direct");
    expect(routingProxyHealth(directFinal)).toMatchObject({
      hasProxyOutbound: true,
      final: "direct",
      finalIsDirect: true,
      needsAttention: true,
    });
    const unsetFinal = setRoutingFinal(parsed, "");
    expect(routingProxyHealth(unsetFinal)).toMatchObject({
      final: "direct",
      finalIsDirect: true,
      needsAttention: true,
    });
  });

  it("default reset restores a proxy fallback while keeping custom and bypass rules", () => {
    const emptyDefault = resetRoutingToDefault(createEmptyRoutingConfig());
    expect(routingOutbounds(emptyDefault)).toEqual([{ type: "vless", tag: "proxy" }]);
    expect(routingFinal(emptyDefault)).toBe("proxy");
    expect(routingProxyHealth(emptyDefault).needsAttention).toBe(false);

    const bypass = {
      config_version: 1,
      outbounds: [],
      route: {
        rules: [
          { ip_cidr: ["10.0.0.0/8"], outbound: "direct" },
          { geosite: ["ir"], outbound: "direct" },
          { geoip: ["ir"], outbound: "direct" },
          { geosite: ["category-ads-all"], outbound: "reject" },
          { domain: ["custom.example"], outbound: "proxy" },
        ],
        final: "direct",
      },
      custom_field: { keep: true },
    };
    const restoredBypass = resetRoutingToDefault(bypass);
    expect(routingOutbounds(restoredBypass)).toEqual([{ type: "vless", tag: "proxy" }]);
    expect(routingFinal(restoredBypass)).toBe("proxy");
    expect(routingRules(restoredBypass)).toEqual(bypass.route.rules);
    expect(restoredBypass.custom_field).toEqual({ keep: true });

    const parsed = parseRoutingConfig(baseSource) ?? {};
    const preferredProxy = resetRoutingToDefault(setRoutingFinal(parsed, "direct"));
    expect(routingFinal(preferredProxy)).toBe("proxy");
    expect(routingRules(preferredProxy)).toEqual(routingRules(parsed));

    const customOnly = {
      config_version: 1,
      outbounds: [{ type: "vless", tag: "main" }],
      route: {
        rules: [
          { domain: ["example.com"], outbound: "removed-tag" },
          { domain: ["marker.example"], outbound: "" },
        ],
        final: "direct",
      },
    };
    const repaired = resetRoutingToDefault(customOnly);
    expect(routingOutbounds(repaired).map((outbound) => outbound.tag)).toEqual(["main"]);
    expect(routingFinal(repaired)).toBe("main");
    expect(routingRules(repaired)[0].outbound).toBe("main");
    expect(routingRules(repaired)[1].outbound).toBe("");

    const twoCustom = {
      config_version: 1,
      outbounds: [
        { type: "vless", tag: "main" },
        { type: "vless", tag: "proxy" },
      ],
      route: { rules: [], final: "direct" },
    };
    expect(routingFinal(resetRoutingToDefault(twoCustom))).toBe("proxy");
  });

  it("adds separately saved Optimizer direct domains without duplicating covered hosts", () => {
    const domains = [
      { host: "steamcontent.com", subdomains: true },
      { host: "store.steampowered.com" },
    ];
    const reset = resetRoutingToDefault({
      config_version: 1,
      outbounds: [],
      route: {
        rules: [{ domain: ["store.steampowered.com"], outbound: "direct" }],
        final: "direct",
      },
    }, domains);
    expect(routingRules(reset)).toEqual([
      { domain: ["store.steampowered.com"], outbound: "direct" },
      { domain_suffix: ["steamcontent.com"], outbound: "direct" },
    ]);
    expect(routingRules(addOptimizerDirectRules(reset, domains))).toEqual(routingRules(reset));

    const full = addOptimizerDirectRules(createEmptyRoutingConfig(), domains);
    expect(routingRules(full)).toEqual([
      { domain_suffix: ["steamcontent.com"], outbound: "direct" },
      { domain: ["store.steampowered.com"], outbound: "direct" },
    ]);
  });
});
