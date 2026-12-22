import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { RouteTesterScreen, describeTraceDecision, validateRouteQuery } from "./RouteTesterScreen";

const trace = {
  target: "cdn.local.example",
  network: "tcp",
  port: 443,
  generation: 2,
  matches: [
    { rule: 0, outbound: "direct", stage: "domain", result: "hit" },
    { rule: 1, outbound: "proxy", stage: "ip", result: "skipped" },
  ],
  outbound: "direct",
  rule: 0,
  stage: "domain",
  final_answer: false,
  candidates: 2,
  rules_checked: 1,
};

describe("route lookup and rule tester", () => {
  it("validates query inputs and describes decisions", () => {
    expect(validateRouteQuery("", 443, "tcp")).toContain("Enter a domain");
    expect(validateRouteQuery("example.com", 0, "tcp")).toContain("Port");
    expect(validateRouteQuery("example.com", 443, "icmp")).toContain("Network");
    expect(validateRouteQuery("203.0.113.7", 443, "tcp")).toBeNull();
    expect(validateRouteQuery("[2001:db8::1]", 443, "tcp")).toBeNull();
    expect(describeTraceDecision(trace)).toContain("Rule #1 matched direct");
    expect(describeTraceDecision({ ...trace, final_answer: true, rule: null, outbound: "proxy" })).toContain("Final outbound proxy");
  });

  it("renders trace form, decision, evaluated rule rows and counts", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RouteTesterScreen initialTarget="cdn.local.example" initialTrace={trace} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Trace route");
    expect(html).toContain("Destination domain or IP");
    expect(html).toContain("Rule #1 matched direct");
    expect(html).toContain("direct");
    expect(html).toContain("#1");
    expect(html).toContain("skipped");
    expect(html).toContain("Rules checked");
    expect(html).toContain("Evaluated rules");
    const longOutbound = "Reality Config Demo (100 GB) Gaming/Work Do Not Download - account@example.com";
    const longHtml = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RouteTesterScreen
            initialTarget="pornhub.com"
            initialTrace={{ ...trace, outbound: longOutbound, rule: null, final_answer: true }}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(longHtml).toContain("Matched rule");
    expect(longHtml).toContain("final");
    expect(longHtml).toContain("route-tester-outbound");
    expect(longHtml).toContain(longOutbound);
  });

  it("renders error and empty states", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RouteTesterScreen initialError="no active profile" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("no active profile");
    expect(html).toContain("Trace did not complete");
  });

  it("shows a real prior backup selection beside the matched group", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <RouteTesterScreen initialTrace={{
            ...trace,
            outbound: "pool",
            rule: null,
            final_answer: true,
            balancer: { tag: "pool", last_selection: { outcome: "fallback", outbound: "backup" } },
          }} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Final group pool");
    expect(html).toContain("Backup selected");
    expect(html).toContain("backup");
  });
});
