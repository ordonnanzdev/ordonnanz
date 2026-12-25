import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DesktopLayoutProvider } from "../desktopLayout";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import {
  DnsScreen,
  describeDnsPath,
  describeDnsResolver,
  describeDnsRoute,
  filterCatalog,
  parseSiteDomains,
  validateDnsName,
} from "./DnsScreen";

const status = {
  mode: "captured-local",
  servers: [
    { tag: "local", address: "local", path: "local" },
    { tag: "remote-selected", address: "https://cloudflare-dns.com/dns-query", path: "tunnel" },
    { tag: "fallback", address: "tls://dns.quad9.net:853", path: "tunnel" },
  ],
  final_server: "remote-selected",
  cache_entries: 2,
  generation: 1,
  udp_dns_available: true,
  encrypted_dns_fallback: false,
  remote_preference: "cloudflare-doh",
  local_preference: "system",
  resolver_options: [
    {
      id: "auto", label: "Automatic (profile DNS, encrypted for Vision)", scope: "remote",
      address: "", protocol: "auto", available: true, note: null,
    },
    {
      id: "cloudflare-doh", label: "Cloudflare DoH", scope: "remote",
      address: "https://cloudflare-dns.com/dns-query", protocol: "doh", available: true, note: null,
    },
    {
      id: "cloudflare-udp", label: "Cloudflare UDP (1.1.1.1)", scope: "remote",
      address: "udp://1.1.1.1:53", protocol: "udp", available: true, note: null,
    },
    {
      id: "system", label: "System DNS (captured before tunnel)", scope: "local",
      address: "local", protocol: "system", available: true, note: null,
    },
    {
      id: "quad9-udp", label: "Quad9 UDP (9.9.9.9)", scope: "local",
      address: "udp://9.9.9.9:53", protocol: "udp", available: true, note: null,
    },
  ],
  local_server: "local",
  remote_server: "remote-selected",
  rules: [
    { server: "local", domain_suffix: [".local.example"], domain_keyword: [] },
  ],
};

const queryResult = {
  name: "example.com",
  qtype: "A",
  status: "ok",
  answers: ["93.184.216.34"],
  source: "upstream",
  server: "remote-selected",
  detail: null,
  cache_entries: 3,
  route_outbound: "proxy",
  route_rule: null,
  route_stage: "final",
  resolver_address: "https://cloudflare-dns.com/dns-query",
  resolver_path: "tunnel",
  latency_ms: 42,
};

const catalog = [
  { id: "cloudflare", role: "tunneled", operator: "Cloudflare", country_iso: null, asn: 13335, protocols: ["udp", "doh"], score: 90 },
  { id: "quad9-de", role: "system", operator: "Quad9", country_iso: "DE", asn: 19281, protocols: ["udp", "dot"], score: 80 },
];

describe("DNS profiles and resolver catalog screen", () => {
  it("keeps the DNS page usable when a background core returns the older status", () => {
    const legacy = {
      mode: "disabled", servers: [], final_server: null, cache_entries: 0, generation: 0,
      udp_dns_available: true, encrypted_dns_fallback: false,
    };
    for (const response of [legacy, { ...status, rules: undefined }, { ...status, resolver_options: [] }]) {
      const html = renderToStaticMarkup(
        <ThemeProvider><I18nProvider><DnsScreen initialStatus={response} /></I18nProvider></ThemeProvider>,
      );
      expect(html).toContain(">Test DNS<");
      expect(html).toContain("Active DNS pipeline");
      expect(html).toContain("Restart the updated core");
      expect(html).not.toContain("Apply DNS choices");
      expect(html).not.toContain("DNS network paths");
    }
  });

  it("validates names, parses multiple sites and filters resolver catalog", () => {
    expect(validateDnsName("")).toContain("Enter");
    expect(validateDnsName("bad name")).toContain("whitespace");
    expect(validateDnsName("example.com")).toBeNull();
    expect(parseSiteDomains("")).toEqual({
      names: [],
      error: "Enter at least one domain name to test.",
    });
    expect(parseSiteDomains("Example.com\ncdn.local.example, example.com")).toEqual({
      names: ["Example.com", "cdn.local.example"],
      error: null,
    });
    expect(parseSiteDomains("good.example\nbad name").error).toContain("Entry 2");
    expect(filterCatalog(catalog, "all", "", "")).toHaveLength(2);
    expect(filterCatalog(catalog, "tunneled", "", "")).toHaveLength(1);
    expect(filterCatalog(catalog, "all", "de", "")).toHaveLength(1);
    expect(filterCatalog(catalog, "all", "", "13335")).toHaveLength(1);
  });

  it("describes routing decisions, resolvers and paths for site results", () => {
    expect(describeDnsRoute(queryResult)).toBe("proxy · final fallback · final stage");
    expect(describeDnsRoute({ ...queryResult, route_outbound: "direct", route_rule: 0, route_stage: "domain" }))
      .toBe("direct · rule #1 · domain stage");
    expect(describeDnsResolver(queryResult))
      .toBe("remote-selected · https://cloudflare-dns.com/dns-query");
    expect(describeDnsPath(queryResult)).toBe("Remote · VPN tunnel");
    expect(describeDnsResolver({ ...queryResult, server: null, source: "cache" })).toBe("DNS cache");
    expect(describeDnsPath({ ...queryResult, resolver_path: "local" })).toBe("Local · physical network");
    expect(describeDnsPath({ ...queryResult, status: "blocked", server: null, resolver_path: "blocked" }))
      .toBe("Blocked before resolution");
  });

  it("shows concise route labels, titled help and visible record types in Compact", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider><I18nProvider><DnsScreen initialStatus={status} /></I18nProvider></ThemeProvider>,
    );
    expect(html).toContain("Outside the VPN");
    expect(html).toContain("Through the VPN");
    expect(html).toContain('aria-label="About DNS network path"');
    expect(html).toContain('aria-label="Help for Sites to test"');
    expect(html).toContain('<fieldset class="dns-query-record" data-shortcut="dns.query-type"');
    expect(html).toContain("<strong>A</strong> <small>IPv4</small>");
    expect(html).toContain("<strong>AAAA</strong> <small>IPv6</small>");
    expect(html).toContain("<summary>Pipeline details</summary>");
    expect(html).not.toContain("Direct rule or direct fallback");
    expect(html).not.toContain("No DNS tests run");
    expect(html).toContain("Edit DNS choices");
    expect(html).toContain("Test sites");
    expect(html).toContain("Flush cache");
  });

  it("renders resolver choices, network paths, query results, catalog filters and rows", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <DesktopLayoutProvider initialLayout="detailed">
            <DnsScreen
              initialStatus={status}
              initialCatalog={catalog}
              initialQuery={queryResult}
            />
          </DesktopLayoutProvider>
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("DNS resolver choices");
    expect(html).toContain("Remote DNS (proxied names)");
    expect(html).toContain("Local DNS (direct names)");
    expect(html).toContain("Cloudflare DoH");
    expect(html).toContain("System DNS (captured before tunnel)");
    expect(html).toContain("Edit DNS choices");
    expect(html).not.toContain("Apply DNS choices");
    expect(html).toContain("DNS network path");
    expect(html).toContain("Local DNS path");
    expect(html).toContain("Remote DNS path");
    expect(html).toContain("https://cloudflare-dns.com/dns-query");
    expect(html).toContain("Physical interface · outside the tunnel");
    expect(html).toContain("VPN tunnel · remote egress");
    expect(html).toContain("Explicit DNS rules");
    expect(html).toContain("suffix .local.example");
    expect(html).toContain("Active DNS pipeline");
    expect(html).toContain("Refresh status");
    expect(html).toContain("Flush cache");
    expect(html).toContain("Test DNS for multiple sites");
    expect(html).toContain("93.184.216.34");
    expect(html).toContain("proxy · final fallback · final stage");
    expect(html).toContain("Remote · VPN tunnel");
    expect(html).toContain("42 ms");
    expect(html).toContain("cloudflare");
    expect(html).toContain("Quad9");
    expect(html).toContain("Score");
  });

  it("renders honest catalog and pipeline empty states when nothing is loaded", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <DesktopLayoutProvider initialLayout="detailed">
            <DnsScreen initialStatus={{ ...status, servers: [], final_server: null, local_server: null, remote_server: null, rules: [] }} />
          </DesktopLayoutProvider>
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("No active resolvers");
    expect(html).toContain("No local resolver catalog loaded");
    expect(html).toContain("No DNS tests run");
    expect(html).toContain("server control plane");
    expect(html).not.toContain("Plain DNS cannot work with this profile");
  });

  it("explains encrypted DNS guidance and shows public resolver probe results when UDP DNS is unavailable", () => {
    const visionStatus = {
      ...status,
      servers: [
        { tag: "public-cloudflare-doh", address: "https://cloudflare-dns.com/dns-query", path: "tunnel" },
        { tag: "public-google-dot", address: "tls://dns.google:853", path: "tunnel" },
      ],
      final_server: "public-cloudflare-doh",
      local_server: "local",
      remote_server: "public-cloudflare-doh",
      remote_preference: "auto",
      udp_dns_available: false,
      encrypted_dns_fallback: true,
      resolver_options: status.resolver_options.map((option) =>
        option.scope === "remote" && option.protocol === "udp"
          ? { ...option, available: false, note: "Requires UDP; choose DoH or DoT for this profile." }
          : option,
      ),
    };
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <DesktopLayoutProvider initialLayout="detailed">
            <DnsScreen
              initialStatus={visionStatus}
              initialProbe={{
                probes: [
                  {
                    provider: "cloudflare", label: "Cloudflare", protocol: "doh",
                    endpoint: "https://cloudflare-dns.com/dns-query", status: "reachable",
                    latency_ms: 84, detail: "Answered a test query in 84 ms through the active profile.",
                  },
                  {
                    provider: "cloudflare", label: "Cloudflare", protocol: "dot",
                    endpoint: "tls://one.one.one.one:853", status: "failed",
                    latency_ms: null, detail: "encrypted DNS query timed out",
                  },
                  {
                    provider: "google", label: "Google", protocol: "doh",
                    endpoint: "https://dns.google/dns-query", status: "reachable",
                    latency_ms: 121, detail: "Answered a test query in 121 ms through the active profile.",
                  },
                ],
              }}
            />
          </DesktopLayoutProvider>
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Plain DNS cannot work with this profile");
    expect(html).toContain("The active profile cannot carry UDP DNS.");
    expect(html).toContain("Cloudflare");
    expect(html).toContain("Quad9");
    expect(html).toContain("Google");
    expect(html).toContain("Check public resolvers");
    expect(html).toContain("DoH");
    expect(html).toContain("DoT");
    expect(html).toContain("Edit DNS choices");
    expect(html).toContain("This profile cannot carry UDP DNS");
    expect(html).toContain("reachable · 84 ms");
    expect(html).toContain("encrypted DNS query timed out");
    expect(html).toContain("reachable · 121 ms");
  });
});
