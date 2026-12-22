import { LINUX_UPDATE_HOSTS, type ConnectionRecommendation } from "./connectionRecommendations";
import { isValidIpOrCidrToken, splitEndpointHost } from "./flowSearch";
import type { DesktopPlatform } from "./platform";
import { asObject, type JsonObject } from "./profileConfig";
import { GEOSITE_TAG_SUGGESTIONS, GEOIP_TAG_SUGGESTIONS } from "./routingRuleSetCatalog";
import { routingRules } from "./routingConfig";

export const linuxRepositories = [...new Set(LINUX_UPDATE_HOSTS.values())];

export interface RoutingSuggestion {
  title: string;
  hint: string;
  rule: {
    outbound: "direct" | "reject";
    network?: string;
    geosite?: string[];
    geoip?: string[];
    domain?: string[];
    domain_suffix?: string[];
    ip_cidr?: string[];
  };
}

export function routingSuggestions(platform: DesktopPlatform, repository: string, torrent?: ConnectionRecommendation) {
  const suggestions: RoutingSuggestion[] = [];
  const catalogRule = (title: string, hint: string, tag: string, outbound: "direct" | "reject") => {
    if (GEOSITE_TAG_SUGGESTIONS.includes(tag)) {
      suggestions.push({ title, hint, rule: { geosite: [tag], outbound } });
    } else if (GEOIP_TAG_SUGGESTIONS.includes(tag)) {
      suggestions.push({ title, hint, rule: { geoip: [tag], outbound } });
    }
  };
  catalogRule("Google Ads", "Block Google ad delivery and sponsored links.", "geosite-google@ads", "reject");
  const adNetworks = ["geosite-amazon@ads", "geosite-facebook@ads", "geosite-twitter@ads"]
    .filter(tag => GEOSITE_TAG_SUGGESTIONS.includes(tag));
  if (adNetworks.length) {
    suggestions.push({
      title: "Other ad networks", hint: "Block ads from selected shopping and social networks.",
      rule: { geosite: adNetworks, outbound: "reject" },
    });
  }
  catalogRule("Broad ad blocking", "Cover multiple networks including Google. Some site features may stop working.",
    "geosite-category-ads-all", "reject");
  catalogRule("App telemetry", "Limit analytics and diagnostic uploads across services.",
    "geosite-category-telemetry", "reject");
  catalogRule("Phishing addresses", "Block listed IP ranges. Shared addresses can affect other sites.",
    "geoip-phishing", "reject");
  catalogRule("Malware addresses", "Block connections to listed IP ranges, even without a hostname.",
    "geoip-malware", "reject");
  catalogRule("Public torrent trackers", "Trackers will see your public IP. Peer connections follow their own rules.",
    "geosite-category-public-tracker", "direct");

  const downloads = "Send updates outside the VPN to save VPN data. Check access on your network first.";
  if (platform === "windows") {
    catalogRule("Windows telemetry", "Limit Microsoft diagnostics. This can affect troubleshooting.",
      "geosite-microsoft@telemetry", "reject");
    catalogRule("Windows Update", downloads, "geosite-win-update", "direct");
  }
  if (platform === "macos") {
    suggestions.push({
      title: "macOS telemetry", hint: "Limit Apple diagnostic uploads. This can affect troubleshooting.",
      rule: { domain_suffix: ["telemetry.apple.com", "metrics.icloud.com", "metrics.apple.com"], outbound: "reject" },
    });
    catalogRule("Apple software downloads", downloads, "geosite-apple-update", "direct");
  }
  if (platform === "linux" && repository) {
    const hosts = [...LINUX_UPDATE_HOSTS].filter(([, name]) => name === repository).map(([host]) => host);
    if (repository === "Ubuntu package updates") {
      suggestions.push({
        title: "Ubuntu crash reports", hint: "Reduce crash uploads. This can affect troubleshooting.",
        rule: { domain_suffix: ["daisy.ubuntu.com"], outbound: "reject" },
      });
    }
    if (repository === "Debian package updates") {
      suggestions.push({
        title: "Debian package statistics", hint: "Limit package usage reports sent over the web.",
        rule: { domain_suffix: ["popcon.debian.org"], outbound: "reject" },
      });
    }
    if (hosts.length) {
      suggestions.push({
        title: repository, hint: downloads,
        rule: { domain: hosts, network: "tcp", outbound: "direct" },
      });
    }
  }
  if (torrent?.service === "Torrent app traffic" && ["tcp", "udp"].includes(torrent.transport)) {
    const ip = splitEndpointHost(torrent.destination);
    if (!ip.includes("/") && isValidIpOrCidrToken(ip)) {
      suggestions.push({
        title: "Torrent app destination",
        hint: "Direct worked recently. Peers can see your public IP. This affects every app and port using this IP and transport.",
        rule: { ip_cidr: [ip + (ip.includes(":") ? "/128" : "/32")], network: torrent.transport, outbound: "direct" },
      });
    }
  }
  return suggestions;
}

export function hasSuggestion(config: JsonObject, suggestion: RoutingSuggestion) {
  const expected = suggestion.rule;
  return routingRules(config).some((rule) =>
    Object.entries(rule).every(([key, value]) => Object.hasOwn(expected, key) || value == null ||
      (Array.isArray(value) && value.length === 0)) &&
    Object.entries(expected).every(([key, value]) => {
      const current = rule[key];
      return Array.isArray(value)
        ? Array.isArray(current) && value.every((target) => current.includes(target))
        : current === value;
    }));
}

export function addSuggestions(config: JsonObject, selected: RoutingSuggestion[]): JsonObject {
  const route = asObject(config.route);
  if ((config.route !== undefined && !route) || (route?.rules !== undefined && !Array.isArray(route.rules))) {
    throw new Error("Fix the route and rules in Advanced JSON before adding recommendations.");
  }
  const rules = [...(route?.rules ?? [])];
  const next = { ...config, route: { ...route, rules } };
  for (const suggestion of selected) {
    if (!hasSuggestion(next, suggestion)) rules.push(suggestion.rule);
  }
  return next;
}
