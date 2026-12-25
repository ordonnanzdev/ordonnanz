import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import type { TestListResponse } from "../daemonApi";
import { TestingScreen, isTerminalTest, outcomeSummary, testKindLabel } from "./TestingScreen";
import { NetworkTestingScreen } from "./NetworkTestingScreen";
import { DesktopLayoutProvider } from "../desktopLayout";

const initial: TestListResponse = {
  concurrency: 4,
  jobs: [
    {
      id: 1, kind: "url", status: "pass", created_at: 1, started_at: 1, finished_at: 2,
      result: { latency_ms: 42, status_code: 204, exit_ip: null, download_bps: null, upload_bps: null, service_results: [], detail: "HTTP 204 in 42 ms" },
      error: null,
    },
    {
      id: 2, kind: "services", status: "unknown", created_at: 1, started_at: 1, finished_at: 2,
      result: { latency_ms: null, status_code: null, exit_ip: null, download_bps: null, upload_bps: null, service_results: [{ name: "dns", status: "unknown", detail: "no tunnel DNS endpoint" }, { name: "canary", status: "unknown", detail: "not configured" }], detail: "2 service check(s): dns=unknown, canary=unknown" },
      error: "2 service check(s): dns=unknown, canary=unknown",
    },
    {
      id: 3, kind: "url", status: "running", created_at: 1, started_at: 1, finished_at: null, result: null, error: null,
    },
  ],
};

describe("profile testing UX", () => {
  it("formats kind labels, terminal states and outcomes", () => {
    expect(testKindLabel("exit_ip")).toBe("Exit IP (STUN)");
    expect(testKindLabel("ping")).toBe("Ping (TCP)");
    expect(testKindLabel("tcp_download")).toBe("TCP download");
    expect(testKindLabel("tcp_upload")).toBe("TCP upload");
    expect(testKindLabel("udp_download")).toBe("UDP download");
    expect(testKindLabel("udp_upload")).toBe("UDP upload");
    expect(testKindLabel("dns")).toBe("DNS test");
    expect(isTerminalTest("pass")).toBe(true);
    expect(isTerminalTest("running")).toBe(false);
    expect(outcomeSummary(initial.jobs[0])).toBe("HTTP 204 in 42 ms");
    expect(outcomeSummary(initial.jobs[2])).toContain("running");
    const css = readFileSync(new URL("./testing.css", import.meta.url), "utf8");
    expect(css).toContain("align-items: start");
    expect(css).not.toContain("align-items: end");
  });

  it("renders test form, jobs table, cancel action and selected result details", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <TestingScreen initial={initial} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Run test");
    expect(html).toContain("Test URL");
    expect(html).toContain("Preset test URL");
    expect(html).toContain("Cloudflare 204 (HTTP)");
    expect(html).toContain("Test jobs (3)");
    expect(html).toContain("HTTP 204 in 42 ms");
    expect(html).toContain("Cancel");
    expect(html).toContain("Result: job #3");
    expect(html).toContain("bounded concurrency (4)");
  });

  it("renders Network Testing with the shared rounded horizontal tab strip and both kept panels", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <DesktopLayoutProvider>
            <NetworkTestingScreen tab="connection" onChange={() => undefined} />
          </DesktopLayoutProvider>
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain('role="tablist" aria-label="Network Testing" aria-orientation="horizontal"');
    expect(html).toContain('class="ui-tabs__list"');
    const tabList = html.slice(html.indexOf('role="tablist"'), html.indexOf('class="ui-tabs__panels"'));
    expect(tabList).toContain('data-icon="activity"');
    expect(tabList).toContain('data-icon="route"');
    expect(tabList).toContain('aria-selected="true"');
    expect(tabList).toContain('aria-selected="false"');
    expect(html).toContain("Loading network tests…");
    expect(html).toContain("Destination domain or IP");
    expect(html).toContain('role="tabpanel"');
  });

  it("renders a selected failed/unknown services result with service statuses", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <TestingScreen initial={{ ...initial, jobs: [initial.jobs[1]] }} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("dns: unknown");
    expect(html).toContain("canary: unknown");
    expect(html).toContain("2 service check(s)");
  });
});
