import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { formatLogTime, serializeLogs } from "./logExport";
import {
  LogsScreen,
  MAX_RENDERED_LOG_ROWS,
  clearButtonLabel,
  clearDialogTitle,
  clearSuccessNotice,
  clearTargetLabel,
  filterLogEntries,
  filterRoutingLogEntries,
  renderWindow,
  sameLogEntries,
} from "./LogsScreen";

const logs = [
  { at: 1700000000, level: "info", message: "profile work activated" },
  { at: 1700000001, level: "debug", message: "noise line ${token}" },
  { at: 1700000002, level: "error", message: "probe failed LI-11" },
  { at: 1700000003, level: "warn", message: "retrying dns" },
];
const routingLogs = [
  { at: 1700000000, level: "info", category: "router", message: "router: profile work connected" },
  { at: 1700000001, level: "info", category: "inbound", message: "inbound/mixed[mixed-in]: inbound connection from 127.0.0.1:50000" },
  { at: 1700000002, level: "error", category: "outbound", message: "outbound/vless[active]: outbound connection to example.com:443 failed: timeout" },
  { at: 1700000003, level: "warn", category: "dns", message: "dns: A blocked.example blocked by policy" },
];
const events = [
  { at: 1700000000, kind: "up", detail: "profile=work" },
  { at: 1700000004, kind: "down", detail: "down requested" },
];

describe("logs and events screen", () => {
  it("filters by level, search and hide pattern", () => {
    expect(filterLogEntries(logs, { level: "info", query: "", hideLines: "" })).toHaveLength(3);
    expect(filterLogEntries(logs, { level: "trace", query: "probe", hideLines: "" })).toHaveLength(1);
    expect(filterLogEntries(logs, { level: "trace", query: "", hideLines: "noise" })).toHaveLength(3);
    expect(filterLogEntries(logs, { level: "trace", query: "", hideLines: "[" })).toHaveLength(4);
    expect(filterLogEntries(logs, { level: "trace", query: "", hideLines: "retry|failed" })).toHaveLength(2);
    expect(filterLogEntries(logs, { level: "error", query: "", hideLines: "" })).toHaveLength(1);
    expect(formatLogTime(1700000000)).toContain("2023-11-14");
  });

  it("filters routing logs by level, category, search and hide pattern", () => {
    expect(
      filterRoutingLogEntries(routingLogs, { level: "trace", query: "", hideLines: "" }, "all"),
    ).toHaveLength(4);
    expect(
      filterRoutingLogEntries(routingLogs, { level: "info", query: "", hideLines: "" }, "dns"),
    ).toHaveLength(1);
    expect(
      filterRoutingLogEntries(
        routingLogs,
        { level: "error", query: "example.com", hideLines: "" },
        "all",
      ),
    ).toHaveLength(1);
    expect(
      filterRoutingLogEntries(routingLogs, { level: "trace", query: "", hideLines: "timeout" }, "all"),
    ).toHaveLength(3);
    expect(
      filterRoutingLogEntries(
        routingLogs,
        { level: "info", query: "127.0.0.1", hideLines: "" },
        "inbound",
      ),
    ).toHaveLength(1);
  });

  it("renders logs, filters, live follow/pause, export and tabs", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <LogsScreen initialLogs={logs} initialEvents={events} initialHideLines="noise" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("profile work activated");
    expect(html).toContain("probe failed LI-11");
    expect(html).not.toContain("noise line");
    expect(html).toContain("Core &amp; app (3/4)");
    expect(html).toContain("Routing (0/0)");
    expect(html).toContain("Events (2/2)");
    expect(html).toContain('aria-orientation="horizontal"');
    const logsTabs = html.slice(html.indexOf('role="tablist"'), html.indexOf('class="ui-tabs__panels"'));
    expect(logsTabs).toContain('data-icon="list"');
    expect(logsTabs).toContain('data-icon="route"');
    expect(logsTabs).toContain('data-icon="activity"');
    expect(html).toContain("Follow live updates");
    expect(html).toContain("More actions");
    expect(html).toContain("action-disclosure");
    expect(html).toContain("Export logs");
    expect(html).toContain('aria-label="Copy logs"');
    expect(html).toContain('aria-label="Copy log entry"');
    expect(html).toContain("Clear logs");
    expect(html).toContain("Hide lines matching");
  });

  it("exports each selected stream or a combined report in time order", () => {
    const sources = { logs, routing: routingLogs, events };
    const combined = JSON.parse(serializeLogs(sources, "all", "json"));
    expect(combined.version).toBe(1);
    expect(combined.entries.map((entry: { source: string }) => entry.source)).toEqual([
      "core", "routing", "events", "core", "routing", "core", "routing", "core", "routing", "events",
    ]);
    expect(JSON.parse(serializeLogs(sources, "routing", "json")).entries).toEqual(
      combined.entries.filter((entry: { source: string }) => entry.source === "routing"),
    );
    expect(serializeLogs(sources, "events", "txt")).toBe(
      "2023-11-14 22:13:20Z  [Events / up]  profile=work\n" +
      "2023-11-14 22:13:24Z  [Events / down]  down requested\n",
    );
  });

  it("preserves multiline log text and protects spreadsheet cells with formula prefixes", () => {
    const message = ' =1+1,"quoted"\nsecond line';
    const sources = { logs: [{ at: 0, level: "info", message }], routing: [], events: [] };
    expect(serializeLogs(sources, "logs", "csv")).toContain(`"' =1+1,""quoted""\nsecond line"\r\n`);
    expect(JSON.parse(serializeLogs(sources, "logs", "json")).entries[0].message).toBe(message);
    expect(serializeLogs(sources, "logs", "txt")).toContain(' =1+1,"quoted"\n    second line');
  });

  it("labels the clear action and confirmation per active tab", () => {
    expect(clearButtonLabel("logs")).toBe("Clear logs");
    expect(clearButtonLabel("routing")).toBe("Clear routing logs");
    expect(clearButtonLabel("events")).toBe("Clear events");
    expect(clearDialogTitle("logs")).toBe("Clear core & app logs?");
    expect(clearDialogTitle("routing")).toBe("Clear routing logs?");
    expect(clearDialogTitle("events")).toBe("Clear events?");
    expect(clearTargetLabel("logs")).toBe("core & app log");
    expect(clearTargetLabel("routing")).toBe("routing log");
    expect(clearTargetLabel("events")).toBe("event");
    expect(clearSuccessNotice("logs", 2)).toBe("Cleared 2 core & app log entries.");
    expect(clearSuccessNotice("events", 1)).toBe("Cleared 1 event entry.");
    expect(clearSuccessNotice("routing", 0)).toBe("Cleared 0 routing log entries.");
  });

  it("renders dedicated routing logs with categories separate from core logs", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <LogsScreen
            initialLogs={[]}
            initialRoutingLogs={routingLogs}
            initialEvents={[]}
            initialTab="routing"
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Routing (4/4)");
    expect(html).toContain("router: profile work connected");
    expect(html).toContain("outbound/vless[active]: outbound connection to example.com:443 failed: timeout");
    expect(html).toContain("Routing category");
    expect(html).toContain("Core &amp; app (0/0)");
    expect(html).toContain("Clear routing logs");
  });

  it("caps rendered log rows while keeping full data for export and skips unchanged polls", () => {
    const many = Array.from({ length: MAX_RENDERED_LOG_ROWS + 5 }, (_, index) => ({
      at: 1700000000 + index,
      level: "info",
      message: `entry ${index}`,
    }));
    const windowed = renderWindow(many);
    expect(windowed.truncated).toBe(true);
    expect(windowed.shown).toHaveLength(MAX_RENDERED_LOG_ROWS);
    expect(windowed.shown[0].message).toBe("entry 5");
    expect(renderWindow(many.slice(0, 3)).truncated).toBe(false);
    expect(sameLogEntries(many, many.slice())).toBe(true);
    const changed = many.slice();
    changed[changed.length - 1] = { ...changed[changed.length - 1], message: "new entry" };
    expect(sameLogEntries(many, changed)).toBe(false);
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <LogsScreen initialLogs={many} initialEvents={[]} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain(`Showing the newest ${MAX_RENDERED_LOG_ROWS} of ${many.length} matching entries`);
  });

  it("renders event tab entries when provided and empty state handling", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <LogsScreen initialLogs={[]} initialEvents={events} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("No log entries match");
  });
});
