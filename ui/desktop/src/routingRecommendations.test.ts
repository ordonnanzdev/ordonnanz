import { describe, expect, it } from "vitest";
import { editProfileJsonc, parseProfileJsonc } from "./profileConfig";
import { routingRules } from "./routingConfig";
import { addSuggestions, routingSuggestions } from "./routingRecommendations";

describe("Routing Core recommendations", () => {
  it("appends independent blocks and Direct rules once and preserves the existing JSONC policy", () => {
    const source = '{ // keep this\n"route":{"rules":[{"domain":["a.test"],"outbound":"reject"}],"final":"proxy"}}';
    const original = parseProfileJsonc(source);
    const all = routingSuggestions("windows", "");
    const google = addSuggestions(original, [all[0]]);
    expect(routingRules(google)).toHaveLength(2);
    expect(routingRules(google)[1]).toEqual({ outbound: "reject", geosite: ["geosite-google@ads"] });
    const combined = addSuggestions(google, all);
    expect(addSuggestions(combined, all)).toEqual(combined);
    expect(routingRules(combined)).toHaveLength(all.length + 1);
    expect(routingRules(combined)).toContainEqual({ outbound: "direct", geosite: ["geosite-win-update"] });
    const draft = editProfileJsonc(source, combined);
    expect(draft).toContain("// keep this");
    expect(parseProfileJsonc(draft)).toEqual(combined);
    expect(routingRules(original)).toHaveLength(1);
    expect(routingRules(combined)[0]).toEqual(routingRules(original)[0]);
  });

  it("limits Linux recommendations to a selected repository", () => {
    expect(routingSuggestions("linux", "").some(s => s.title.includes("package updates"))).toBe(false);
    const ubuntu = routingSuggestions("linux", "Ubuntu package updates");
    expect(ubuntu.at(-1)?.rule.domain).toContain("security.ubuntu.com");
    expect(JSON.stringify(ubuntu)).not.toContain("debian.org");
    expect(JSON.stringify(routingSuggestions("linux", "Debian package updates"))).toContain("popcon.debian.org");
  });

  it("uses catalog lists for independent domain and address decisions", () => {
    const rules = routingSuggestions("macos", "").map(item => item.rule);
    expect(rules).toContainEqual({ outbound: "direct", geosite: ["geosite-apple-update"] });
    expect(rules).toContainEqual({ outbound: "direct", geosite: ["geosite-category-public-tracker"] });
    expect(rules).toContainEqual({ outbound: "reject", geosite: ["geosite-category-ads-all"] });
    expect(rules).toContainEqual({ outbound: "reject", geosite: ["geosite-category-telemetry"] });
    expect(rules).toContainEqual({ outbound: "reject", geoip: ["geoip-phishing"] });
    expect(rules).toContainEqual({ outbound: "reject", geoip: ["geoip-malware"] });
  });

  it("scopes torrent rules to a single address and transport", () => {
    const flow = { service: "Torrent app traffic", host: "", destination: "[2001:db8::1]:5000", transport: "udp" };
    expect(routingSuggestions("other", "", flow).at(-1)?.rule).toEqual({
      outbound: "direct", ip_cidr: ["2001:db8::1/128"], network: "udp",
    });
    expect(routingSuggestions("other", "", { ...flow, destination: "0.0.0.0/0" })).toEqual(routingSuggestions("other", ""));
  });

  it("refuses malformed rule lists", () => {
    expect(() => addSuggestions({ route: { rules: {} } }, routingSuggestions("windows", ""))).toThrow("Advanced JSON");
  });
});
