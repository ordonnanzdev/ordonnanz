import type { EventEntry, LogEntry, RoutingLogEntry } from "../daemonApi";

export type LogsTab = "logs" | "routing" | "events";
export type LogScope = LogsTab | "all";
export type LogFormat = "txt" | "csv" | "json";

export const logSourceLabels = {
  logs: "Core & app",
  routing: "Routing",
  events: "Events",
};

interface LogSources {
  logs: LogEntry[];
  routing: RoutingLogEntry[];
  events: EventEntry[];
}

interface ExportEntry {
  at: number;
  source: LogsTab;
  level?: string;
  category?: string;
  event?: string;
  message: string;
}

const isoTime = (at: number): string => {
  const date = new Date(at * 1000);
  return Number.isNaN(date.getTime()) ? String(at) : date.toISOString();
};

export const formatLogTime = (at: number): string =>
  isoTime(at).replace("T", " ").replace(/\.\d+Z$/, "Z");

export const formatLogLine = ({ at, source, level, category, event, message }: ExportEntry): string => {
  const fields = [logSourceLabels[source], level?.toUpperCase(), category, event].filter(Boolean);
  return `${formatLogTime(at)}  [${fields.join(" / ")}]  ${message.replace(/\r\n|\r|\n/g, "\n    ")}`;
};

// Quote CSV fields and keep spreadsheet applications from evaluating log text as a formula.
const csvCell = (value: string): string => {
  const safe = /^[\t\r\n]|^\s*[=+\-@＝＋－＠]/u.test(value) ? `'${value}` : value;
  return `"${safe.replaceAll('"', '""')}"`;
};

const collectEntries = (sources: LogSources, scope: LogScope): ExportEntry[] => {
  const entries: ExportEntry[] = [];
  if (scope === "logs" || scope === "all") {
    for (const { at, level, message } of sources.logs) entries.push({ at, source: "logs", level, message });
  }
  if (scope === "routing" || scope === "all") {
    for (const { at, level, category, message } of sources.routing) entries.push({ at, source: "routing", level, category, message });
  }
  if (scope === "events" || scope === "all") {
    for (const { at, kind, detail } of sources.events) entries.push({ at, source: "events", event: kind, message: detail });
  }
  if (scope === "all") entries.sort((a, b) => a.at - b.at);
  return entries;
};

const jsonRecords = (entries: ExportEntry[]) => entries.map(({ at, source, ...fields }) => ({
  timestamp: isoTime(at), source: source === "logs" ? "core" : source, ...fields,
}));

export function serializeDiagnostics(
  sources: LogSources,
  details: Record<string, unknown>,
  unavailable: string[],
): string {
  return JSON.stringify({
    version: 1,
    kind: "ordonnanz-diagnostics",
    captured_at: new Date().toISOString(),
    unavailable,
    ...details,
    entries: jsonRecords(collectEntries(sources, "all")),
  }, null, 2) + "\n";
}

export function serializeLogs(sources: LogSources, scope: LogScope, format: LogFormat): string {
  const entries = collectEntries(sources, scope);
  if (format === "txt") return entries.map(formatLogLine).join("\n") + "\n";
  if (format === "json") {
    return JSON.stringify({ version: 1, entries: jsonRecords(entries) }, null, 2) + "\n";
  }
  const rows = entries.map(({ at, source, level, category, event, message }) =>
    [isoTime(at), logSourceLabels[source], level ?? "", category ?? "", event ?? "", message].map(csvCell).join(","),
  );
  return ["timestamp,source,level,category,event,message", ...rows].join("\r\n") + "\r\n";
}
