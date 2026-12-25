import { notify } from "../notifications";
import { useEffect, useMemo, useRef, useState } from "react";
import { saveLogExport } from "../bridge/client";
import { networkApi, type EventEntry, type LogEntry, type RoutingLogEntry } from "../daemonApi";
import { useI18n } from "../i18n";
import { useDesktopLayout } from "../desktopLayout";
import {
  DialogPresence,
  Badge,
  Button,
  Dialog,
  DialogActions,
  EmptyState,
  ErrorBanner,
  Panel,
  SelectField,
  Switch,
  Tabs,
  TextField,
  Toolbar,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { CopyButton } from "../components/CopyButton";
import { describeFailure } from "./SettingsScreen";
import { shouldPoll } from "../polling";
import { formatLogLine, formatLogTime, logSourceLabels, serializeLogs, type LogFormat, type LogsTab, type LogScope } from "./logExport";

import { DiagnosticsExportDialog } from "./DiagnosticsExportDialog";

const LEVEL_ORDER: Record<string, number> = { trace: 0, debug: 1, info: 2, warn: 3, error: 4 };

export interface LogFilters {
  level: string;
  query: string;
  hideLines: string;
}

export const filterLogEntries = (entries: LogEntry[], filters: LogFilters): LogEntry[] => {
  const needle = filters.query.trim().toLowerCase();
  const hide = filters.hideLines.trim();
  let hidePattern: RegExp | null = null;
  if (hide) {
    try {
      hidePattern = new RegExp(hide, "i");
    } catch {
      hidePattern = null;
    }
  }
  const minimum = LEVEL_ORDER[filters.level] ?? 0;
  return entries.filter((entry) => {
    const level = entry.level.toLowerCase();
    if ((LEVEL_ORDER[level] ?? 2) < minimum) return false;
    if (needle && !entry.message.toLowerCase().includes(needle)) return false;
    if (hide) {
      if (hidePattern) {
        if (hidePattern.test(entry.message)) return false;
      } else if (entry.message.toLowerCase().includes(hide.toLowerCase())) {
        return false;
      }
    }
    return true;
  });
};

export const filterRoutingLogEntries = (
  entries: RoutingLogEntry[],
  filters: LogFilters,
  category = "all",
): RoutingLogEntry[] => {
  const needle = filters.query.trim().toLowerCase();
  const hide = filters.hideLines.trim();
  let hidePattern: RegExp | null = null;
  if (hide) {
    try {
      hidePattern = new RegExp(hide, "i");
    } catch {
      hidePattern = null;
    }
  }
  const minimum = LEVEL_ORDER[filters.level] ?? 0;
  const wantedCategory = category.trim().toLowerCase();
  return entries.filter((entry) => {
    const level = entry.level.toLowerCase();
    if ((LEVEL_ORDER[level] ?? 2) < minimum) return false;
    if (wantedCategory && wantedCategory !== "all" && entry.category.toLowerCase() !== wantedCategory) {
      return false;
    }
    if (needle && !`${entry.category} ${entry.message}`.toLowerCase().includes(needle)) {
      return false;
    }
    if (hide) {
      if (hidePattern) {
        if (hidePattern.test(entry.message)) return false;
      } else if (entry.message.toLowerCase().includes(hide.toLowerCase())) {
        return false;
      }
    }
    return true;
  });
};

/** Maximum rows rendered per log table to keep the webview DOM bounded. */
export const MAX_RENDERED_LOG_ROWS = 250;

/** Return the newest slice of matching entries and whether rows were omitted. */
export const renderWindow = <T,>(
  entries: T[],
  limit = MAX_RENDERED_LOG_ROWS,
): { shown: T[]; truncated: boolean } =>
  entries.length > limit
    ? { shown: entries.slice(-limit), truncated: true }
    : { shown: entries, truncated: false };

export const sameLogEntries = (previous: LogEntry[], next: LogEntry[]): boolean =>
  previous.length === next.length &&
  (previous.length === 0 ||
    (previous[previous.length - 1].at === next[next.length - 1].at &&
      previous[previous.length - 1].message === next[next.length - 1].message));

export const sameRoutingLogEntries = (
  previous: RoutingLogEntry[],
  next: RoutingLogEntry[],
): boolean =>
  previous.length === next.length &&
  (previous.length === 0 ||
    (previous[previous.length - 1].at === next[next.length - 1].at &&
      previous[previous.length - 1].message === next[next.length - 1].message));

export const sameEventEntries = (previous: EventEntry[], next: EventEntry[]): boolean =>
  previous.length === next.length &&
  (previous.length === 0 ||
    (previous[previous.length - 1].at === next[next.length - 1].at &&
      previous[previous.length - 1].kind === next[next.length - 1].kind &&
      previous[previous.length - 1].detail === next[next.length - 1].detail));

export const clearButtonLabel = (tab: LogsTab): string =>
  tab === "logs" ? "Clear logs" : tab === "routing" ? "Clear routing logs" : "Clear events";

export const clearDialogTitle = (tab: LogsTab): string =>
  tab === "logs"
    ? "Clear core & app logs?"
    : tab === "routing"
      ? "Clear routing logs?"
      : "Clear events?";

export const clearTargetLabel = (tab: LogsTab): string =>
  tab === "logs" ? "core & app log" : tab === "routing" ? "routing log" : "event";

export const clearSuccessNotice = (tab: LogsTab, entriesCleared: number): string =>
  `Cleared ${entriesCleared} ${clearTargetLabel(tab)} ${entriesCleared === 1 ? "entry" : "entries"}.`;

export interface LogsScreenProps {
  initialLogs?: LogEntry[];
  initialRoutingLogs?: RoutingLogEntry[];
  initialEvents?: EventEntry[];
  initialPaused?: boolean;
  initialHideLines?: string;
  initialTab?: LogsTab;
}

export const LogsScreen = ({
  initialLogs,
  initialRoutingLogs,
  initialEvents,
  initialPaused = false,
  initialHideLines = "",
  initialTab = "logs",
}: LogsScreenProps) => {
  const { t } = useI18n();
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const [tab, setTab] = useState<LogsTab>(initialTab);
  const [logs, setLogs] = useState<LogEntry[]>(initialLogs ?? []);
  const [routingLogs, setRoutingLogs] = useState<RoutingLogEntry[]>(initialRoutingLogs ?? []);
  const [events, setEvents] = useState<EventEntry[]>(initialEvents ?? []);
  const [level, setLevel] = useState("trace");
  const [query, setQuery] = useState("");
  const [hideLines, setHideLines] = useState(initialHideLines);
  const [routingCategory, setRoutingCategory] = useState("all");
  const [paused, setPaused] = useState(initialPaused);
  const [follow, setFollow] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [diagnosticsOpen, setDiagnosticsOpen] = useState(false);
  const [exportScope, setExportScope] = useState<LogScope>(initialTab);
  const [exportFormat, setExportFormat] = useState<LogFormat>("txt");
  const [exportFiltered, setExportFiltered] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  const [exportNotice, setExportNotice] = useState("");
  const fetchEpochRef = useRef(0);
  const hasInitial = initialLogs !== undefined || initialRoutingLogs !== undefined;
  const [loading, setLoading] = useState(!hasInitial);

  const fetchData = async () => {
    const epoch = fetchEpochRef.current;
    const [nextLogs, nextRoutingLogs, nextEvents] = await Promise.all([
      networkApi.logs(0),
      networkApi.routingLogs(0),
      networkApi.events(),
    ]);
    if (epoch !== fetchEpochRef.current) return;
    setLogs((previous) => (sameLogEntries(previous, nextLogs) ? previous : nextLogs));
    setRoutingLogs((previous) =>
      sameRoutingLogEntries(previous, nextRoutingLogs) ? previous : nextRoutingLogs,
    );
    setEvents((previous) =>
      sameEventEntries(previous, nextEvents) ? previous : nextEvents,
    );
  };

  useEffect(() => {
    if (hasInitial) return;
    let alive = true;
    Promise.all([networkApi.logs(0), networkApi.routingLogs(0), networkApi.events()])
      .then(([nextLogs, nextRoutingLogs, nextEvents]) => {
        if (!alive) return;
        setLogs(nextLogs);
        setRoutingLogs(nextRoutingLogs);
        setEvents(nextEvents);
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => { alive = false; };
  }, [hasInitial]);

  useEffect(() => {
    if (paused || !follow || hasInitial) return;
    const timer = setInterval(() => {
      if (!shouldPoll()) return;
      const epoch = fetchEpochRef.current;
      Promise.all([networkApi.logs(0), networkApi.routingLogs(0), networkApi.events()])
        .then(([nextLogs, nextRoutingLogs, nextEvents]) => {
          if (epoch !== fetchEpochRef.current) return;
          setLogs((previous) =>
            sameLogEntries(previous, nextLogs) ? previous : nextLogs,
          );
          setRoutingLogs((previous) =>
            sameRoutingLogEntries(previous, nextRoutingLogs)
              ? previous
              : nextRoutingLogs,
          );
          setEvents((previous) =>
            sameEventEntries(previous, nextEvents) ? previous : nextEvents,
          );
        })
        .catch((failure) => setError(describeFailure(failure)));
    }, 1500);
    return () => clearInterval(timer);
  }, [paused, follow, hasInitial]);

  const visibleLogs = useMemo(
    () => filterLogEntries(logs, { level, query, hideLines }),
    [logs, level, query, hideLines],
  );
  const visibleRoutingLogs = useMemo(
    () => filterRoutingLogEntries(routingLogs, { level, query, hideLines }, routingCategory),
    [routingLogs, level, query, hideLines, routingCategory],
  );
  const visibleEvents = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return events.filter((event) =>
      !needle || event.kind.toLowerCase().includes(needle) || event.detail.toLowerCase().includes(needle),
    );
  }, [events, query]);

  const matchingSources = { logs: visibleLogs, routing: visibleRoutingLogs, events: visibleEvents };
  const exportSources = exportFiltered ? matchingSources : { logs, routing: routingLogs, events };
  const exportCount = exportScope === "all"
    ? exportSources.logs.length + exportSources.routing.length + exportSources.events.length
    : exportSources[exportScope].length;

  const openExport = () => {
    setExportScope(tab);
    setExportError("");
    setExportOpen(true);
  };
  const closeExport = () => {
    if (!exporting) setExportOpen(false);
  };
  const saveExport = async () => {
    if (exporting || !exportCount) return;
    setExporting(true);
    setExportError("");
    setExportNotice("");
    try {
      const content = serializeLogs(exportSources, exportScope, exportFormat);
      const filename = await saveLogExport(exportScope, exportFormat, content);
      const notice = `Saved ${filename} in Downloads.`;
      setExportNotice(notice);
      setExportOpen(false);
      notify(notice);
    } catch (failure) {
      setExportError(describeFailure(failure));
    } finally {
      setExporting(false);
    }
  };

  const clearActiveTab = () => {
    const activeTab = tab;
    void (async () => {
      try {
        setClearing(true);
        fetchEpochRef.current += 1;
        const response =
          activeTab === "logs"
            ? await networkApi.clearLogs()
            : activeTab === "routing"
              ? await networkApi.clearRoutingLogs()
              : await networkApi.clearEvents();
        if (activeTab === "logs") setLogs([]);
        else if (activeTab === "routing") setRoutingLogs([]);
        else setEvents([]);
        setConfirmClear(false);
        notify(clearSuccessNotice(activeTab, response.entries_cleared));
      } catch (failure) {
        setError(describeFailure(failure));
        setConfirmClear(false);
      } finally {
        setClearing(false);
      }
    })();
  };

  if (loading) {
    return <Panel title={t("nav.logs")}><p role="status">Loading logs…</p></Panel>;
  }

  const renderedLogs = renderWindow(visibleLogs);
  const renderedRoutingLogs = renderWindow(visibleRoutingLogs);
  const renderedEvents = renderWindow(visibleEvents);

  const logsPanel = visibleLogs.length === 0 ? (
    <EmptyState title="No log entries match" description="Adjust the level/search/hide filters or reconnect to generate logs." />
  ) : (
    <>
      {renderedLogs.truncated && (
        <p className="ui-field__hint" role="note">
          Showing the newest {MAX_RENDERED_LOG_ROWS} of {visibleLogs.length} matching entries.
          Copy or export to include every matching entry.
        </p>
      )}
      <div className="log-table-wrap">
      <table className="ui-table log-table">
        <caption className="ui-visually-hidden">Daemon log entries</caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Level</th>
            <th scope="col">Message</th>
            <th scope="col" className="ui-cell-actions"><span className="ui-visually-hidden">Copy</span></th>
          </tr>
        </thead>
        <tbody>
          {renderedLogs.shown.map((entry, index) => (
            <tr key={`${entry.at}-${index}`}>
              <td className="ui-code" dir="ltr">{formatLogTime(entry.at)}</td>
              <td>
                <Badge tone={entry.level === "error" ? "danger" : entry.level === "warn" ? "warning" : "neutral"}>
                  {entry.level}
                </Badge>
              </td>
              <td className="log-message" dir="ltr">
                <TruncatedText text={entry.message} maxChars={120} dir="ltr" />
              </td>
              <td className="log-copy-cell ui-cell-actions">
                <CopyButton label="Copy log entry" iconOnly getText={() => formatLogLine({ ...entry, source: "logs" })} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </>
  );

  const routingPanel = visibleRoutingLogs.length === 0 ? (
    <EmptyState
      title="No routing log entries match"
      description="Connect to a profile, then browse through the local proxy or use the flow tunnel to see inbound, outbound, DNS and connection logs here."
    />
  ) : (
    <>
      {renderedRoutingLogs.truncated && (
        <p className="ui-field__hint" role="note">
          Showing the newest {MAX_RENDERED_LOG_ROWS} of {visibleRoutingLogs.length} matching entries.
          Copy or export to include every matching entry.
        </p>
      )}
      <div className="log-table-wrap">
      <table className="ui-table log-table">
        <caption className="ui-visually-hidden">Routing and connection log entries</caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Level</th>
            <th scope="col">Category</th>
            <th scope="col">Message</th>
            <th scope="col" className="ui-cell-actions"><span className="ui-visually-hidden">Copy</span></th>
          </tr>
        </thead>
        <tbody>
          {renderedRoutingLogs.shown.map((entry, index) => (
            <tr key={`${entry.at}-${index}`}>
              <td className="ui-code" dir="ltr">{formatLogTime(entry.at)}</td>
              <td>
                <Badge tone={entry.level === "error" ? "danger" : entry.level === "warn" ? "warning" : "neutral"}>
                  {entry.level}
                </Badge>
              </td>
              <td><Badge tone="info">{entry.category}</Badge></td>
              <td className="log-message" dir="ltr">
                <TruncatedText text={entry.message} maxChars={120} dir="ltr" />
              </td>
              <td className="log-copy-cell ui-cell-actions">
                <CopyButton label="Copy log entry" iconOnly getText={() => formatLogLine({ ...entry, source: "routing" })} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </>
  );

  const eventsPanel = visibleEvents.length === 0 ? (
    <EmptyState title="No events match" description="State changes such as up, down, apply and settings appear here." />
  ) : (
    <>
      {renderedEvents.truncated && (
        <p className="ui-field__hint" role="note">
          Showing the newest {MAX_RENDERED_LOG_ROWS} of {visibleEvents.length} matching events.
          Copy or export to include every matching entry.
        </p>
      )}
      <div className="log-table-wrap">
      <table className="ui-table log-table">
        <caption className="ui-visually-hidden">Daemon state-change events</caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Event</th>
            <th scope="col">Detail</th>
            <th scope="col" className="ui-cell-actions"><span className="ui-visually-hidden">Copy</span></th>
          </tr>
        </thead>
        <tbody>
          {renderedEvents.shown.map((entry, index) => (
            <tr key={`${entry.at}-${index}`}>
              <td className="ui-code" dir="ltr">{formatLogTime(entry.at)}</td>
              <td><Badge tone="info">{entry.kind}</Badge></td>
              <td className="log-message" dir="ltr">
                <TruncatedText text={entry.detail} maxChars={120} dir="ltr" />
              </td>
              <td className="log-copy-cell ui-cell-actions">
                <CopyButton label="Copy event" iconOnly getText={() =>
                  formatLogLine({ at: entry.at, source: "events", event: entry.kind, message: entry.detail })} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </>
  );

  const logActions = (
    <>
      <div className="logs-action-group" role="group" aria-label="Log updates">
        <Button shortcut="logs.refresh" onClick={() => { void fetchData().catch((failure) => setError(describeFailure(failure))); }}>
          {t("common.refresh")}
        </Button>
        <Button shortcut="logs.pause" variant={paused ? "primary" : "secondary"} onClick={() => setPaused((value) => !value)}>
          {paused ? "Resume" : "Pause"}
        </Button>
      </div>
      <div className="logs-action-group logs-action-group--export" role="group" aria-label="Manage log entries">
        <details className="action-disclosure logs-more-actions">
          <summary>More actions</summary>
          <div className="action-disclosure__menu">
            <Button shortcut="logs.export" onClick={openExport}>Export logs</Button>
            <Button onClick={() => setDiagnosticsOpen(true)}>Export diagnostics report</Button>
            <CopyButton label="Copy logs" hint="Copy all matching entries from this tab"
              disabled={!matchingSources[tab].length} getText={() => serializeLogs(matchingSources, tab, "txt")} />
          </div>
        </details>
        <Button shortcut="logs.clear" variant="danger" onClick={() => setConfirmClear(true)}>
          {clearButtonLabel(tab)}
        </Button>
      </div>
    </>
  );

  return (
    <div className="logs-screen">
      {error && <ErrorBanner message={error} />}
      <Panel
        title={t("nav.logs")}
        shortcut="logs.main"
        guidance="Core and app logs, routing logs and state-change events; credentials are never logged."
        actions={compact ? undefined : logActions}
      >
        {compact && <Toolbar className="logs-action-bar ui-action-surface" label="Log actions">{logActions}</Toolbar>}
        {exportNotice && <p className="ui-field__hint" role="status">{exportNotice}</p>}
        <div className="logs-filters" data-shortcut="logs.filters">
          <TextField
            label="Search messages"
            shortcut="logs.search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="domain, error code, profile…"
          />
          <SelectField label="Minimum level" shortcut="logs.level" value={level} onChange={(event) => setLevel(event.target.value)}>
            <option value="trace">Trace</option>
            <option value="debug">Debug</option>
            <option value="info">Info</option>
            <option value="warn">Warning</option>
            <option value="error">Error</option>
          </SelectField>
          {tab === "routing" && (
            <SelectField
              label="Routing category"
              shortcut="logs.category"
              value={routingCategory}
              onChange={(event) => setRoutingCategory(event.target.value)}
            >
              <option value="all">All</option>
              <option value="router">Router</option>
              <option value="inbound">Inbound</option>
              <option value="outbound">Outbound</option>
              <option value="dns">DNS</option>
              <option value="connection">Connection</option>
            </SelectField>
          )}
          <TextField
            label="Hide lines matching"
            shortcut="logs.hide"
            ltr
            value={hideLines}
            onChange={(event) => setHideLines(event.target.value)}
            hint="Regex when valid, otherwise case-insensitive substring."
          />
        </div>
        <div className="logs-switches">
          <Switch checked={follow} onChange={setFollow} label="Follow live updates" shortcut="logs.follow" />
          <p className="ui-field__hint" role="status">
            {paused ? "Paused — new entries are not fetched." : follow ? "Following — refreshing continuously." : "Follow is off; use Refresh."}
          </p>
        </div>
        <Tabs
          tabs={[
            { id: "logs", icon: "list", label: `Core & app (${visibleLogs.length}/${logs.length})`, content: logsPanel, shortcut: "logs.tab.logs" },
            { id: "routing", icon: "route", label: `Routing (${visibleRoutingLogs.length}/${routingLogs.length})`, content: routingPanel, shortcut: "logs.tab.routing" },
            { id: "events", icon: "activity", label: `Events (${visibleEvents.length}/${events.length})`, content: eventsPanel, shortcut: "logs.tab.events" },
          ]}
          active={tab}
          onChange={(value) => setTab(value as "logs" | "routing" | "events")}
        />
      </Panel>
      <DialogPresence present={diagnosticsOpen}>
        {diagnosticsOpen && <DiagnosticsExportDialog onClose={() => setDiagnosticsOpen(false)} />}
      </DialogPresence>
      <Dialog
        open={exportOpen}
        title="Export logs"
        onClose={closeExport}
        footer={<DialogActions dismiss={
          <Button disabled={exporting} onClick={closeExport}>Cancel</Button>
        } actions={
          <Button variant="primary" disabled={!exportCount} loading={exporting}
            onClick={() => { void saveExport(); }}>Save file</Button>
        } />}
      >
        {exportError && <ErrorBanner message={exportError} />}
        <SelectField label="Source" disabled={exporting} value={exportScope}
          onChange={(event) => setExportScope(event.target.value as LogScope)}>
          <option value="logs">{logSourceLabels.logs}</option>
          <option value="routing">{logSourceLabels.routing}</option>
          <option value="events">{logSourceLabels.events}</option>
          <option value="all">All three sources</option>
        </SelectField>
        <SelectField label="Format" disabled={exporting} value={exportFormat}
          onChange={(event) => setExportFormat(event.target.value as LogFormat)}>
          <option value="txt">Plain text (.txt)</option>
          <option value="csv">Spreadsheet (.csv)</option>
          <option value="json">Structured data (.json)</option>
        </SelectField>
        <label className="logs-export-filter">
          <input type="checkbox" checked={exportFiltered} disabled={exporting}
            onChange={(event) => setExportFiltered(event.target.checked)} />
          Apply current filters
        </label>
        <p className="ui-field__hint" role="status">
          {exportCount} {exportCount === 1 ? "entry" : "entries"} will be saved in Downloads.
        </p>
      </Dialog>
      <Dialog
        open={confirmClear}
        title={clearDialogTitle(tab)}
        onClose={() => setConfirmClear(false)}
        footer={<DialogActions dismiss={
          <Button shortcut="logs.confirm-cancel" onClick={() => setConfirmClear(false)}>Cancel</Button>
        } actions={
          <Button shortcut="logs.confirm-clear" variant="danger" loading={clearing} onClick={clearActiveTab}>
              Clear entries
            </Button>
        } />}
      >
        <p>
          This permanently removes all retained {clearTargetLabel(tab)} entries from the daemon.
          New activity continues to be recorded.
        </p>
      </Dialog>
    </div>
  );
};
