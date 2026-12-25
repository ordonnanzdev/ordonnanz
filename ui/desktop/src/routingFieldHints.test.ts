import { describe, expect, it } from "vitest";
import type { JsonObject } from "./profileConfig";
import { isValidIpOrCidrToken } from "./flowSearch";
import {
  ROUTING_FIELD_SUGGESTIONS,
  existingRoutingFieldValues,
  suggestRoutingFieldValues,
  validateRoutingConfigDraft,
  validateRoutingBalancerDraft,
  validateRoutingFieldToken,
  validateRoutingProtocolToken,
} from "./routingFieldHints";

const config: JsonObject = {
  config_version: 1,
  outbounds: [
    { type: "vless", tag: "proxy", server_port: 443 },
    { type: "trojan", tag: "backup", server_port: 443, detour: "proxy" },
  ],
  route: {
    rules: [
      { outbound: "direct", domain_suffix: [".ir", ".local"], network: "tcp" },
      { outbound: "proxy", ip_cidr: ["10.0.0.0/8"], geosite: ["category-ads-all"] },
    ],
    final: "proxy",
  },
};

describe("routing field hints and draft syntax checks", () => {
  it("reports invalid probe and ranking values before a measured group is saved", () => {
    const group = {
      tag: "pool", members: ["proxy"], strategy: "least_load",
      settings: { tolerance: 1.1, expected: 1.5, costs: [{ match: "", value: -1 }] },
    };
    const draft = {
      ...config,
      route: { observatory: { mode: "burst", subject_selector: ["proxy"], probe: {
        destination: "https://user:pass@probe.example.test", interval: "0s", sampling: 1025,
      } } },
    };
    expect(validateRoutingBalancerDraft(draft, group, null).map((issue) => issue.pointer))
      .toEqual(expect.arrayContaining([
        "/route/observatory/probe/destination", "/route/observatory/probe/sampling",
        "/route/observatory/probe/interval", "/route/balancers/0/settings/expected",
        "/route/balancers/0/settings/tolerance", "/route/balancers/0/settings/costs",
      ]));
  });

  it("validates group membership, probe coverage and exclusive route targets", () => {
    const configured: JsonObject = {
      ...config,
      route: {
        rules: [{ domain: ["traffic.example.test"], balancer: "pool" }],
        final_balancer: "pool",
        balancers: [{ tag: "pool", selector: ["pro"], strategy: "least_ping" }],
        observatory: { mode: "background", subject_selector: ["proxy"], probe_url: "https://probe.example.test" },
      },
    };
    expect(validateRoutingConfigDraft(configured)).toEqual([]);
    const invalid = {
      ...configured,
      route: {
        rules: [{ outbound: "direct", balancer: "pool" }],
        final_balancer: "missing",
        balancers: [{ tag: "pool", members: ["proxy"], fallback: "backup", strategy: "least_ping" }],
      },
    };
    expect(validateRoutingConfigDraft(invalid).filter((issue) => issue.severity === "error")
      .map((issue) => issue.pointer)).toEqual([
      "/route/balancers/0/fallback", "/route/balancers/0/strategy",
      "/route/rules/0/balancer", "/route/final_balancer",
    ]);
  });
  it("validates field-specific token syntax honestly", () => {
    expect(validateRoutingFieldToken("domain", "example.com")).toBeNull();
    expect(validateRoutingFieldToken("domain", "https://example.com")).toContain("without a scheme");
    expect(validateRoutingFieldToken("domain", "bad_domain.com")).toContain("Invalid hostname");
    expect(validateRoutingFieldToken("domain", "example..com")).toContain("Invalid hostname");
    expect(validateRoutingFieldToken("domain_suffix", ".ir")).toBeNull();
    expect(validateRoutingFieldToken("domain_suffix", ".local.example")).toBeNull();
    expect(validateRoutingFieldToken("domain_suffix", "ir")).toBeNull();
    expect(validateRoutingFieldToken("domain_suffix", "..ir")).toContain("Invalid domain suffix");
    expect(validateRoutingFieldToken("domain_suffix", "http://.ir")).toContain("without a scheme");
    expect(validateRoutingFieldToken("domain_keyword", "ads")).toBeNull();
    expect(validateRoutingFieldToken("domain_keyword", "two words")).toContain("cannot contain spaces");
    expect(validateRoutingFieldToken("domain_regex", "^ads\\.")).toBeNull();
    expect(validateRoutingFieldToken("domain_regex", "[broken")).toContain("Invalid regular expression");
    expect(validateRoutingFieldToken("domain_regex", "(?=ads)")).toContain("RE2-compatible");
    expect(validateRoutingFieldToken("domain_regex", "(a)\\1")).toContain("RE2-compatible");
    expect(validateRoutingFieldToken("ip_cidr", "10.0.0.0/8")).toBeNull();
    expect(validateRoutingFieldToken("ip_cidr", "2001:db8::/32")).toBeNull();
    expect(validateRoutingFieldToken("ip_cidr", "::1")).toBeNull();
    expect(validateRoutingFieldToken("ip_cidr", "10.0.0.0/33")).toContain("Invalid IP or CIDR");
    expect(validateRoutingFieldToken("ip_cidr", "example.com")).toContain("Invalid IP or CIDR");
    expect(validateRoutingFieldToken("geoip", "ir")).toBeNull();
    expect(validateRoutingFieldToken("geoip", "geoip-microsoft")).toBeNull();
    expect(validateRoutingFieldToken("geoip", "iran?")).toContain("Invalid GeoIP code");
    expect(validateRoutingFieldToken("geosite", "category-ads-all")).toBeNull();
    expect(validateRoutingFieldToken("geosite", "geosite-microsoft")).toBeNull();
    expect(validateRoutingFieldToken("geosite", "geosite-microsoft@cn")).toBeNull();
    expect(validateRoutingFieldToken("geosite", "geosite-airchina@!cn")).toBeNull();
    expect(validateRoutingFieldToken("geosite", "bad code")).toContain("Invalid Geosite code");
    expect(validateRoutingFieldToken("process_name", "Telegram")).toBeNull();
    expect(validateRoutingFieldToken("process_name", "/Applications/Telegram")).toContain("not a file path");
    expect(validateRoutingFieldToken("domain", "   ")).toContain("Enter a value");
    expect(validateRoutingProtocolToken("tls")).toBeNull();
    expect(validateRoutingProtocolToken("bittorrent")).toBeNull();
    expect(validateRoutingProtocolToken("bad protocol")).toContain("Invalid protocol");
    expect(isValidIpOrCidrToken("192.168.0.0/16")).toBe(true);
    expect(isValidIpOrCidrToken("not-an-ip")).toBe(false);
  });

  it("suggests field-appropriate values as the user types and filters existing tokens", () => {
    expect(suggestRoutingFieldValues("domain_suffix", ".", [], [".ir"])).toEqual(
      expect.arrayContaining([".local", ".lan", ".example"]),
    );
    expect(suggestRoutingFieldValues("domain_suffix", ".", [], [".ir"])).not.toContain(".ir");
    expect(suggestRoutingFieldValues("ip_cidr", "10.")).toEqual(["10.0.0.0/8"]);
    expect(suggestRoutingFieldValues("ip_cidr", "192")).toContain("192.168.0.0/16");
    const geoipSuggestions = suggestRoutingFieldValues("geoip", "i");
    expect(geoipSuggestions[0]).toBe("geoip-ir");
    expect(geoipSuggestions).toContain("geoip-ir");
    expect(suggestRoutingFieldValues("geoip", "priv")).toContain("private");
    expect(suggestRoutingFieldValues("geoip", "microsoft")[0]).toBe("geoip-microsoft");
    expect(suggestRoutingFieldValues("geosite", "ads")).toEqual(
      expect.arrayContaining(["geosite-ads", "geosite-category-ads", "geosite-category-ads-all"]),
    );
    expect(suggestRoutingFieldValues("geosite", "microsoft")[0]).toBe("geosite-microsoft");
    expect(suggestRoutingFieldValues("geosite", "microsoft")).toEqual(
      expect.arrayContaining([
        "geosite-microsoft",
        "geosite-microsoft-dev",
        "geosite-microsoft-pki",
        "geosite-microsoft@cn",
      ]),
    );
    expect(suggestRoutingFieldValues("geosite", "geosite-microsoft")).toContain("geosite-microsoft");
    expect(suggestRoutingFieldValues("geosite", "microsoft", [], ["geosite-microsoft"])).not.toContain("geosite-microsoft");
    expect(suggestRoutingFieldValues("process_name", "fire")).toEqual(["firefox"]);
    expect(suggestRoutingFieldValues("domain_suffix", ".custom", [".custom"], [])).toEqual(
      expect.arrayContaining([".custom"]),
    );
    expect(suggestRoutingFieldValues("domain_suffix", "", [".custom"], [])[0]).toBe(".ir");
    expect(suggestRoutingFieldValues("domain_suffix", "zzz-no-match")).toEqual([]);
    expect(ROUTING_FIELD_SUGGESTIONS.ip_cidr).toContain("10.0.0.0/8");
    expect(existingRoutingFieldValues(config, "domain_suffix")).toEqual([".ir", ".local"]);
    expect(existingRoutingFieldValues(config, "geosite")).toEqual(["category-ads-all"]);
  });

  it("accepts the managed Bypass Iran Geosite tag in the second rule", () => {
    const bypassDraft = (hostedTag: string): JsonObject => ({
      ...config,
      route: {
        rules: [
          { outbound: "direct", domain_suffix: [".local"] },
          { outbound: "direct", geosite: ["geosite-ir", hostedTag] },
        ],
        final: "proxy",
      },
    });
    const checksum = "0123456789abcdef".repeat(4);
    expect(validateRoutingConfigDraft(bypassDraft(`geosite-ir-hosted-${checksum}`))).toEqual([]);
    for (const invalidChecksum of [checksum.slice(1), `${checksum.slice(1)}g`]) {
      expect(validateRoutingConfigDraft(bypassDraft(`geosite-ir-hosted-${invalidChecksum}`)))
        .toEqual([expect.objectContaining({ pointer: "/route/rules/1/geosite/1", severity: "error" })]);
    }
  });

  it("reports clean documents and actionable draft syntax issues", () => {
    expect(validateRoutingConfigDraft(config)).toEqual([]);
    const broken: JsonObject = {
      config_version: 1,
      outbounds: [
        { type: "vless", tag: "proxy", server_port: 70000, detour: "missing" },
        { type: "trojan", tag: "proxy" },
        { type: "trojan", tag: "self", detour: "self" },
        { type: "trojan", tag: "" },
      ],
      route: {
        rules: [
          { outbound: "missing", ip_cidr: ["10.0.0.0/99"], domain_regex: ["[bad"], network: "icmp" },
          { outbound: "direct", domain_suffix: [".ok"] },
          { outbound: "direct" },
        ],
        final: "ghost",
      },
    };
    const issues = validateRoutingConfigDraft(broken);
    const pointers = issues.map((issue) => issue.pointer);
    expect(pointers).toContain("/outbounds/0/server_port");
    expect(pointers).toContain("/outbounds/0/detour");
    expect(pointers).toContain("/outbounds/1/tag");
    expect(pointers).toContain("/outbounds/2/detour");
    expect(pointers).toContain("/outbounds/3/tag");
    expect(pointers).toContain("/route/rules/0/outbound");
    expect(pointers).toContain("/route/rules/0/ip_cidr/0");
    expect(pointers).toContain("/route/rules/0/domain_regex/0");
    expect(pointers).toContain("/route/rules/0/network");
    expect(pointers).toContain("/route/rules/2");
    expect(pointers).toContain("/route/final");
    expect(issues.find((issue) => issue.pointer === "/route/rules/2")?.severity).toBe("warning");
    expect(issues.find((issue) => issue.pointer === "/route/rules/0/outbound")?.message).toContain("undefined outbound");
  });
});
