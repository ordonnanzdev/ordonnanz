import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider as DesktopThemeProvider } from "../theme";
import { DesktopLayoutProvider } from "../desktopLayout";
import type { ReactNode } from "react";
import { UiModeProvider } from "../uiMode";
import { RoutingScreen, bypassJobLabel, summarizeRouting } from "./RoutingScreen";
import { RoutingWorkspace } from "./RoutingWorkspace";
import { RoutingCoreVisualEditor } from "./RoutingCoreEditor";

const ThemeProvider = ({ children }: { children: ReactNode }) => (
  <DesktopThemeProvider><DesktopLayoutProvider initialLayout="detailed">{children}</DesktopLayoutProvider></DesktopThemeProvider>
);

const source = `{
  // route comment
  "config_version": 1,
  "outbounds": [{ "type": "vless", "tag": "proxy" }, { "type": "direct", "tag": "direct" }],
  "route": {
    "rules": [
      { "domain_suffix": [".local.example"], "outbound": "direct" },
      { "ip_cidr": ["203.0.113.0/24"], "network": "tcp", "outbound": "proxy" }
    ],
    "final": "proxy",
  }
}`;

describe("routing profiles editor", () => {
  it("describes catalog-only rules by tag in the draft summary", () => {
    const summary = summarizeRouting(JSON.stringify({ route: { rules: [
      { geosite: ["geosite-google@ads"], outbound: "reject" },
      { geoip: ["geoip-phishing"], outbound: "reject" },
    ] } }));
    expect(summary?.rules.map(rule => rule.summary)).toEqual(["geosite=geosite-google@ads", "geoip=geoip-phishing"]);
  });

  it.each(["Windows", "Macintosh", "Linux", "Other"])("shows only relevant recommendations on %s", userAgent => {
    vi.stubGlobal("navigator", { userAgent });
    try {
      const html = renderToStaticMarkup(
        <ThemeProvider><I18nProvider><RoutingScreen initialSource={source} /></I18nProvider></ThemeProvider>,
      );
      expect(html.indexOf("Recommendations")).toBeGreaterThan(html.indexOf("Bypass lists"));
      expect(html.indexOf("Recommendations")).toBeLessThan(html.indexOf("Routing profile editor"));
      for (const label of ["Google Ads", "Other ad networks", "App telemetry", "Select all", "Add to draft"]) {
        expect(html).toContain(label);
      }
      expect(html.includes("Windows Update")).toBe(userAgent === "Windows");
      expect(html.includes("Windows telemetry")).toBe(userAgent === "Windows");
      expect(html.includes("Apple software downloads")).toBe(userAgent === "Macintosh");
      expect(html.includes("macOS telemetry")).toBe(userAgent === "Macintosh");
      expect(html.includes("Linux distribution")).toBe(userAgent === "Linux");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("parses JSONC routing summaries with rules/final/outbounds", () => {
    const summary = summarizeRouting(source);
    expect(summary?.final).toBe("proxy");
    expect(summary?.outbounds).toEqual(["proxy", "direct"]);
    expect(summary?.rules).toHaveLength(2);
    expect(summary?.rules[0].outbound).toBe("direct");
    expect(summary?.rules[0].summary).toContain("domain_suffix=.local.example");
    expect(summary?.rules[1].summary).toContain("network=tcp");
    expect(summarizeRouting("{ broken")).toBeNull();
  });

  it("renders Routing Workspace with shared icon tabs and kept panels", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <UiModeProvider initialMode="basic">
            <RoutingWorkspace tab="dns" onChange={() => undefined} onOpenConnection={() => undefined} />
          </UiModeProvider>
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain('aria-label="Routing"');
    expect(html).toContain('aria-orientation="horizontal"');
    const tabList = html.slice(html.indexOf('role="tablist"'), html.indexOf('class="ui-tabs__panels"'));
    expect(tabList).toContain('data-icon="waypoints"');
    expect(tabList).toContain('data-icon="globe"');
    expect(tabList).toMatch(/role="tab"[^>]*aria-selected="false"[^>]*>.*?Routing<\/button>/s);
    expect(tabList).toMatch(/role="tab"[^>]*aria-selected="true"[^>]*>.*?DNS<\/button>/s);
    expect(html.match(/class="ui-tabs__panel"/g)?.length).toBe(2);
  });

  it("uses named help and omits idle progress and the duplicate rule list in Compact", () => {
    const html = renderToStaticMarkup(
      <DesktopThemeProvider>
        <I18nProvider><RoutingScreen initialSource={source} initialPresets={[]} /></I18nProvider>
      </DesktopThemeProvider>,
    );
    expect(html).toContain('aria-label="Google Ads"');
    expect(html).toContain('aria-label="Routing rules"');
    expect(html).toContain("Direct rules bypass the VPN.");
    expect(html).not.toContain("No bypass download running.");
    expect(html).not.toContain('<ol class="routing-rules">');
    expect(html).not.toContain('aria-label="How routing rules are evaluated"');
  });

  it("renders routing editor, rule summary, validation status and apply action", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen
            initialSource={source}
            initialMode="json"
            initialValidation={{ valid: true, diagnostics: [] }}
            initialPresets={[
              {
                id: "bypass-iran",
                name: "Bypass Iran",
                description: "Proxy all traffic except local networks and Iranian domains/IPs.",
                source_url: "https://example.com/Bypass_Iran",
              },
            ]}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Routing profile editor");
    expect(html).toContain("Routing JSONC document");
    expect(html).toContain("Final outbound");
    expect(html).toContain("proxy");
    expect(html).toContain("#1");
    expect(html).toContain("domain_suffix=.local.example");
    expect(html).toContain("No error diagnostics");
    expect(html).toContain("Validate route");
    expect(html).toContain("Apply");
    expect(html).toContain("Bypass lists");
    expect(html).toContain("Bypass Iran");
    expect(html).toContain("Download &amp; apply");
    expect(html).toContain("Custom bypass profile source");
    expect(html).toContain("No bypass download running.");
    expect(html).toContain('aria-valuenow="0"');
    expect(html).not.toMatch(/throne/i);
  });

  it("shows grouped targets in rules, final routing and the visual editor", () => {
    const grouped = JSON.stringify({
      config_version: 1,
      outbounds: [{ type: "vless", tag: "east" }, { type: "vless", tag: "west" }],
      route: {
        balancers: [{ tag: "pool", members: ["east", "west"], strategy: "round_robin" }],
        rules: [{ domain: ["traffic.example.test"], balancer: "pool" }],
        final_balancer: "pool",
      },
    });
    expect(summarizeRouting(grouped)).toMatchObject({ final: "pool", rules: [{ outbound: "pool" }] });
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen initialSource={grouped} initialMode="ui" initialPresets={[]} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Add outbound group");
    expect(html).toContain("Round robin");
    expect(html).toContain("east, west");
    expect(html).toContain("Current final: <strong>pool</strong>");
    expect(html).toContain("Final route");
  });

  it("defaults Routing Core to the visual editor with flow preview, outbounds, rules and final fallback", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen
            initialSource={source}
            initialValidation={{ valid: true, diagnostics: [] }}
            onOpenConnection={() => undefined}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Visual editor");
    expect(html).toContain("Advanced JSON");
    expect(html).toContain('role="tablist" aria-label="Routing editor mode" aria-orientation="horizontal"');
    expect(html).toContain('aria-selected="true"');
    expect(html).toContain("Routing flow preview");
    expect(html).toContain("Routing Core flow preview");
    expect(html).toContain("Routing Core");
    expect(html).toContain("Direct / bypass");
    expect(html).toContain("Proxy outbounds");
    expect(html).toContain("Blocked / reject");
    expect(html).toContain("Add outbound");
    expect(html).toContain("routing-outbounds-table");
    expect(html).toContain('role="region" aria-label="Configured outbounds" tabindex="0"');
    expect(html).toContain('scope="row"');
    expect(html).toContain("Configured outbounds");
    expect(html).toContain('aria-label="Actions for outbound proxy"');
    expect(html).not.toContain("Edit outbound proxy");
    expect(html).toContain("VLESS");
    expect(html).toContain("Rule #2");
    expect(html).toContain("Final fallback");
    expect(html).toContain("Security &amp; transport");
    expect(html).toContain("Rule #1");
    expect(html).not.toContain("Outbound tag");
    expect(html).not.toContain("Show UUID");
    expect(html).toContain("Routing rules");
    expect(html).toContain("Add rule");
    expect(html).toContain("domain_suffix");
    expect(html).toContain(".local.example");
    expect(html).toContain("203.0.113.0/24");
    expect(html).toContain("Routing rules in evaluation order");
    expect(html).toContain('aria-label="Actions for rule 1"');
    expect(html).not.toContain('role="dialog"');
    expect(html).toContain("routing-core-clean");
    expect(html).toContain("Document syntax checks");
    expect(html).toContain("No local syntax issues found.");
    expect(html).toContain("Final fallback");
    expect(html).toContain("Edit final fallback");
    expect(html).toContain("Open Connection");
    expect(html).toContain("Reset changes");
    expect(html).toContain("Reset routing");
    expect(html).toContain("Reset to default");
    expect(html).toContain("Full reset");
    expect(html).toContain("Keeps existing outbounds, custom rules and bypass rules (for example Bypass Iran).");
    expect(html).toContain("Rewrites the entire routing document to an empty default.");
    expect(html).toContain("Every custom outbound,");
    expect(html).toContain("routing rule and bypass rule is deleted.");
    expect(html).toContain("Reset changes in the toolbar only discards unsaved edits back to the applied");
    expect(html).toContain("These two resets change the routing document itself:");
    expect(html).not.toContain("routing-core-warning");
    expect(html).not.toContain("No proxy outbound");
    expect(html).toContain("Validate route");
    expect(html).toContain("Apply");
    expect(html).not.toContain("Routing JSONC document");
  });

  it("explains that Optimizer owns saved direct domain rules and how to return them to normal routing", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <RoutingCoreVisualEditor
          config={{ config_version: 1, outbounds: [], route: { rules: [], final: "proxy" } }}
          dirty={false}
          optimizerDirectDomains={[{ host: "steamcontent.com", subdomains: true }]}
          onChange={() => undefined}
        />
      </ThemeProvider>,
    );
    expect(html).toContain("Optimizer controls direct routing for");
    expect(html).toContain("steamcontent.com + *.steamcontent.com");
    expect(html).toContain("restored automatically if their rules are removed or changed");
    expect(html).toContain("remove or disable its direct domain rule in Optimizer → Service routes");
  });

  it("explains that an empty outbound list creates no proxy path and offers the guided add action", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen
            initialSource='{"config_version":1,"outbounds":[],"route":{"rules":[],"final":"direct"}}'
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("No outbounds defined yet.");
    expect(html).toContain("Nothing connects to a proxy automatically.");
    expect(html).toContain("Configure the first outbound");
    expect(html).toContain("With no outbound defined, no proxy path is created automatically");
    expect(html).toContain("routing-core-warning");
    expect(html).toContain("No proxy outbound and the final fallback is direct");
    expect(html).toContain("Traffic is not sent through a proxy");
    expect(html).toContain("Reset to default keeps your outbounds and rules (including bypass rules such as");
    expect(html).toContain("Full reset deletes custom configuration.");
    expect(html).not.toContain('role="dialog"');
  });

  it("warns when the final fallback is direct even though a proxy outbound exists", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen
            initialSource={JSON.stringify({
              config_version: 1,
              outbounds: [{ type: "vless", tag: "proxy", server: "edge.example.com", server_port: 443 }],
              route: { rules: [], final: "direct" },
            })}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("The final fallback is direct");
    expect(html).toContain("Unmatched traffic bypasses the tunnel because the final fallback is direct.");
    expect(html).not.toContain("No proxy outbound and the final fallback is direct");
  });

  it("warns when there is no proxy outbound even if the final fallback is reject", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen
            initialSource={JSON.stringify({
              config_version: 1,
              outbounds: [],
              route: { rules: [], final: "reject" },
            })}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("No proxy outbound is defined");
    expect(html).toContain("Only the built-in direct/reject paths exist");
  });

  it("shows an empty visual document state and can open Advanced JSON", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("No routing document loaded yet");
    expect(html).toContain("Create routing document");
    expect(html).toContain("Open Advanced JSON");
    expect(html).not.toContain("Routing JSONC document");
  });

  it("keeps Advanced JSON as the default when interface mode is Advanced", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <UiModeProvider initialMode="advanced">
          <I18nProvider>
            <RoutingScreen initialSource={source} />
          </I18nProvider>
        </UiModeProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Routing JSONC document");
    expect(html).toContain("id=\"routing-editor-mode-json\" aria-selected=\"true\"");
    expect(html).toContain("routing-editor-mode-ui\" aria-selected=\"false\"");
  });

  it("describes bypass job stages and renders progress/status with file counts", () => {
    expect(
      bypassJobLabel({
        id: 1,
        status: "running",
        stage: "resolving-rule-sets",
        message: "Downloading rule-set geosite-ir (2/2) — 1.2 MiB / 3.4 MiB",
        progress: 62,
        downloaded_files: 1,
        downloaded_bytes: 1280000,
        started_at: 1,
      }),
    ).toBe("Downloading rule-sets");
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen
            initialSource={source}
            initialBypassJob={{
              id: 7,
              status: "running",
              stage: "resolving-rule-sets",
              message: "Downloading rule-set geosite-ir (2/2) — 1.2 MiB / 3.4 MiB",
              progress: 62,
              downloaded_files: 1,
              downloaded_bytes: 1280000,
              started_at: 1,
            }}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Downloading rule-sets");
    expect(html).toContain("62%");
    expect(html).toContain('role="progressbar"');
    expect(html).toContain('aria-valuenow="62"');
    expect(html).toContain("Downloading rule-set geosite-ir");
    expect(html).toContain("1 file(s)");
  });

  it("wraps long rule summaries instead of truncating them", () => {
    const longSource = JSON.stringify({
      config_version: 1,
      outbounds: [{ type: "vless", tag: "proxy" }],
      route: {
        rules: [{
          outbound: "direct",
          ip_cidr: [
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
            "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
          ],
        }],
        final: "proxy",
      },
    }, null, 2);
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen initialSource={longSource} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("ip_cidr=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,169.254.0.0/16,100.64.0.0/10,::1/128,fc00::/7,fe80::/10");
    expect(html).toContain("routing-rules__summary");
  });

  it("shows diagnostics and invalid state", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen
            initialSource="{ broken"
            initialValidation={{
              valid: false,
              diagnostics: [{ code: "ORD1001", severity: "error", pointer: "/", message: "invalid JSON" }],
            }}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Document has syntax errors");
    expect(html).toContain("Open Advanced JSON");
    expect(html).toContain("ORD1001");
    expect(html).toContain("invalid JSON");
  });

  it("keeps the feedback live region in place but hides it when empty without reserving space", () => {
    const css = readFileSync(new URL("./routing.css", import.meta.url), "utf8");
    expect(css).toContain(".routing-feedback:empty { display: none; }");
    expect(css).not.toMatch(/\.routing-feedback \{[^}]*min-block-size/);
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RoutingScreen initialSource={source} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain('<div class="routing-feedback" aria-live="polite"></div>');
  });
});
