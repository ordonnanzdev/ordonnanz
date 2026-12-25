import { notify } from "../notifications";
import { useEffect, useState } from "react";
import {
  systemApi,
  type ComponentProcessView,
  type StorageFileView,
  type StorageLocationView,
  type SystemMonitoringResponse,
} from "../daemonApi";
import { useI18n } from "../i18n";
import { useDesktopLayout } from "../desktopLayout";
import {
  Badge,
  Button,
  EmptyState,
  ErrorBanner,
  KeyValue,
  Panel,
  StatusBadge,
  Switch,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { describeFailure } from "./SettingsScreen";
import { shouldPoll } from "../polling";
import { formatMapTime, platformName } from "./RoutingSystemScreen";

export const processRoleLabel = (role: string): string => {
  switch (role) {
    case "tunnel-session":
      return "Tunnel session";
    case "daemon":
      return "Daemon core";
    case "desktop":
      return "Desktop host";
    case "helper":
      return "Helper process";
    case "component":
      return "Component";
    default:
      return role || "Process";
  }
};

export const roleUptimeSeconds = (
  processes: ComponentProcessView[],
  role: string,
): number | null =>
  processes.find((process) => process.role === role)?.uptime_secs ?? null;

export const formatUptime = (seconds: number | null): string => {
  if (seconds === null || !Number.isFinite(seconds)) return "—";
  const safe = Math.max(0, Math.floor(seconds));
  const days = Math.floor(safe / 86_400);
  const hours = Math.floor((safe % 86_400) / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const secs = safe % 60;
  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${secs}s`;
  return `${secs}s`;
};

const formatPercent = (value: number): string =>
  `${new Intl.NumberFormat("en-US", { maximumFractionDigits: 1 }).format(Number.isFinite(value) ? value : 0)}%`;

const storageCategoryLabel = (category: string): string => {
  switch (category) {
    case "profiles":
      return "Profile storage";
    case "subscription-profiles":
      return "Subscription profiles";
    case "rule-sets":
      return "Rule-set cache";
    case "daemon-state":
      return "Daemon state";
    case "subscriptions":
      return "Subscription seed";
    case "other-state":
      return "Other state";
    case "profile":
      return "Profile";
    case "subscription-profile":
      return "Subscription profile";
    case "subscription-seed":
      return "Subscription seed";
    default:
      return category;
  }
};

const LocationTable = ({
  locations,
  formatBytes,
}: {
  locations: StorageLocationView[];
  formatBytes: (bytes: number) => string;
}) => (
  <div className="log-table-wrap">
    <table className="ui-table routing-table">
      <caption className="ui-visually-hidden">Managed storage locations and sizes</caption>
      <thead>
        <tr>
          <th scope="col">Category</th>
          <th scope="col">Location</th>
          <th scope="col">Path</th>
          <th scope="col" data-align="end">Size</th>
          <th scope="col" data-align="end">Files</th>
          <th scope="col">State</th>
          <th scope="col">Note</th>
        </tr>
      </thead>
      <tbody>
        {locations.map((location, index) => (
          <tr key={`${location.category}-${index}`}>
            <td><Badge tone="info">{storageCategoryLabel(location.category)}</Badge></td>
            <td><TruncatedText text={location.label} maxChars={44} /></td>
            <td dir="ltr"><TruncatedText text={location.path} maxChars={64} dir="ltr" /></td>
            <td dir="ltr" data-align="end">{formatBytes(location.bytes)}</td>
            <td dir="ltr" data-align="end">{location.files}</td>
            <td>
              <StatusBadge status={location.exists ? "present" : "absent"} tone={location.exists ? "success" : "neutral"} />
            </td>
            <td><TruncatedText text={location.note ?? "—"} maxChars={48} /></td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

const FileTable = ({
  files,
  formatBytes,
}: {
  files: StorageFileView[];
  formatBytes: (bytes: number) => string;
}) => (
  <div className="log-table-wrap">
    <table className="ui-table routing-table">
      <caption className="ui-visually-hidden">Configuration files with sizes and paths</caption>
      <thead>
        <tr>
          <th scope="col">Kind</th>
          <th scope="col">Name</th>
          <th scope="col">Path</th>
          <th scope="col" data-align="end">Size</th>
          <th scope="col" data-align="end">Modified</th>
        </tr>
      </thead>
      <tbody>
        {files.map((file, index) => (
          <tr key={`${file.path}-${index}`}>
            <td><Badge tone="accent">{storageCategoryLabel(file.category)}</Badge></td>
            <td dir="ltr"><TruncatedText text={file.name} maxChars={40} dir="ltr" /></td>
            <td dir="ltr"><TruncatedText text={file.path} maxChars={72} dir="ltr" /></td>
            <td dir="ltr" data-align="end">{formatBytes(file.bytes)}</td>
            <td dir="ltr" data-align="end">{file.modified_at === null ? "—" : formatMapTime(file.modified_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

const ProcessTable = ({
  processes,
  formatBytes,
}: {
  processes: ComponentProcessView[];
  formatBytes: (bytes: number) => string;
}) => (
  <div className="log-table-wrap">
    <table className="ui-table routing-table">
      <caption className="ui-visually-hidden">Running ordonnanz component processes and resource usage</caption>
      <thead>
        <tr>
          <th scope="col">Component</th>
          <th scope="col">PID / PPID</th>
          <th scope="col">State</th>
          <th scope="col" data-align="end">CPU</th>
          <th scope="col" data-align="end">RAM</th>
          <th scope="col" data-align="end">Virtual</th>
          <th scope="col" data-align="end">Disk read / write</th>
          <th scope="col" data-align="end">GPU</th>
          <th scope="col" data-align="end">Process uptime</th>
          <th scope="col">Executable and storage path</th>
        </tr>
      </thead>
      <tbody>
        {processes.map((process) => (
          <tr key={process.pid}>
            <td>
              <Badge tone={process.role === "daemon" ? "success" : process.role === "desktop" ? "accent" : "info"}>
                {processRoleLabel(process.role)}
              </Badge>
              <div className="ui-field__hint" dir="ltr">
                <TruncatedText text={process.name} maxChars={32} dir="ltr" />
              </div>
            </td>
            <td dir="ltr">{process.pid} / {process.ppid}</td>
            <td dir="ltr"><TruncatedText text={process.state || "—"} maxChars={12} dir="ltr" /></td>
            <td dir="ltr" data-align="end">{formatPercent(process.cpu_percent)}</td>
            <td dir="ltr" data-align="end">{formatBytes(process.memory_bytes)}</td>
            <td dir="ltr" data-align="end">
              {process.virtual_memory_bytes === null ? "—" : formatBytes(process.virtual_memory_bytes)}
            </td>
            <td dir="ltr" data-align="end">
              {process.disk_read_bytes === null && process.disk_write_bytes === null
                ? "—"
                : `${process.disk_read_bytes === null ? "—" : formatBytes(process.disk_read_bytes)} / ${
                    process.disk_write_bytes === null ? "—" : formatBytes(process.disk_write_bytes)
                  }`}
            </td>
            <td dir="ltr" data-align="end">{process.gpu_percent === null ? "—" : formatPercent(process.gpu_percent)}</td>
            <td dir="ltr" data-align="end">{formatUptime(process.uptime_secs)}</td>
            <td dir="ltr">
              <TruncatedText text={process.executable} maxChars={72} dir="ltr" />
              <div className="ui-field__hint" dir="ltr">
                {process.executable_bytes === null
                  ? "Binary size unavailable"
                  : `Binary ${formatBytes(process.executable_bytes)}`}
                {process.notes.length > 0 ? ` · ${process.notes.join("; ")}` : ""}
              </div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

export interface MonitoringScreenProps {
  initialData?: SystemMonitoringResponse;
  initialError?: string;
}

export const MonitoringScreen = ({ initialData, initialError }: MonitoringScreenProps) => {
  const { t, formatBytes } = useI18n();
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const [data, setData] = useState<SystemMonitoringResponse | null>(initialData ?? null);
  const [loading, setLoading] = useState(!initialData && !initialError);
  const [busy, setBusy] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [error, setError] = useState<string | null>(initialError ?? null);

  const refresh = (manual = true) => {
    if (manual) {
      setBusy(true);
      setError(null);
    }
    systemApi
      .monitoring()
      .then((response) => {
        setData(response);
        setLoading(false);
        setError(null);
        if (manual) {
          notify("Monitoring snapshot refreshed from the live daemon.");
        }
      })
      .catch((failure) => {
        setLoading(false);
        setError(describeFailure(failure));
      })
      .finally(() => {
        if (manual) setBusy(false);
      });
  };

  useEffect(() => {
    if (initialData || initialError) return;
    refresh(false);
    // Initial load only; polling is managed by the effect below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialData, initialError]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(() => {
      if (shouldPoll()) refresh(false);
    }, 2000);
    return () => clearInterval(timer);
    // Refresh uses stable state setters and the latest API helper.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRefresh]);

  if (loading) {
    return (
      <Panel title="System monitoring">
        <p role="status">Loading system monitoring snapshot…</p>
      </Panel>
    );
  }

  if (!data) {
    return (
      <div className="routing-system-screen">
        {error && <ErrorBanner message={error} action={<Button size="sm" shortcut="monitoring.retry" onClick={() => refresh()}>Retry</Button>} />}
        <Panel title="System monitoring" guidance="Storage, configuration files and per-component resource usage.">
          <EmptyState
            title="Monitoring unavailable"
            description="The daemon could not collect the storage or process snapshot. Retry after checking the daemon state and OS tools."
          />
        </Panel>
      </div>
    );
  }

  const gpuNote = data.notes.find((note) => note.toLowerCase().includes("gpu"));
  const coreUptime = roleUptimeSeconds(data.processes, "daemon");
  const appUptime = roleUptimeSeconds(data.processes, "desktop");

  return (
    <div className="routing-system-screen">
      {error && <ErrorBanner message={error} action={<Button size="sm" shortcut="monitoring.retry" onClick={() => refresh()}>Retry</Button>} />}
      <Panel
        title="System monitoring"
        shortcut="monitoring.summary"
        guidance="Live storage footprint, configuration file locations and per-component CPU, memory, disk and GPU measurements."
        actions={
          <>
            <StatusBadge status={platformName(data.platform)} />
            <Button shortcut="monitoring.refresh" loading={busy} onClick={() => refresh()}>{t("common.refresh")}</Button>
          </>
        }
      >
        <Switch
          checked={autoRefresh}
          onChange={setAutoRefresh}
          shortcut="monitoring.auto-refresh"
          label="Auto refresh every 2 seconds"
          hint="Polls the daemon only while this screen is open."
        />
        <dl className="connection-metrics__grid">
          <KeyValue label="Platform"><span>{platformName(data.platform)}</span></KeyValue>
          <KeyValue label="Hostname"><span dir="ltr">{data.hostname}</span></KeyValue>
          <KeyValue label="Collected"><span dir="ltr">{formatMapTime(data.generated_at)}</span></KeyValue>
          <KeyValue label="Managed storage"><span dir="ltr">{formatBytes(data.storage.total_bytes)}</span></KeyValue>
          <KeyValue label="Config footprint">
            <span dir="ltr">{formatBytes(data.storage.config_bytes)} ({data.storage.config_files} file(s))</span>
          </KeyValue>
          <KeyValue label="Components"><span dir="ltr">{data.processes.length}</span></KeyValue>
          <KeyValue label="Core uptime"><span dir="ltr">{formatUptime(coreUptime)}</span></KeyValue>
          <KeyValue label="App uptime"><span dir="ltr">{formatUptime(appUptime)}</span></KeyValue>
          <KeyValue label="Total CPU"><span dir="ltr">{formatPercent(data.total_cpu_percent)}</span></KeyValue>
          <KeyValue label="Total RAM"><span dir="ltr">{formatBytes(data.total_memory_bytes)}</span></KeyValue>
        </dl>
        {data.notes.length > 0 && (
          <div className="routing-system-notes" role="note">
            <p className="ui-field__hint">Collector notes (unavailable counters are reported honestly):</p>
            <ul>
              {data.notes.map((note, index) => (
                <li key={index}>{note}</li>
              ))}
            </ul>
          </div>
        )}
      </Panel>

      <Panel
        title="Storage and configuration files"
        shortcut="monitoring.storage"
        description={compact ? undefined : `Profiles: ${data.storage.profiles_dir} · State: ${data.storage.state_dir}`}
        guidance={<span dir="ltr">Profiles: {data.storage.profiles_dir} · State: {data.storage.state_dir}. Files are read-only measurements reported by the daemon.</span>}
      >
        <LocationTable locations={data.storage.locations} formatBytes={formatBytes} />
        <p><strong>Configuration files ({data.storage.files.length})</strong></p>
        {data.storage.files.length === 0 ? (
          <EmptyState
            title="No configuration files found"
            description={compact ? undefined : "No profile or state configuration files exist in the managed directories yet."}
          />
        ) : (
          <FileTable files={data.storage.files} formatBytes={formatBytes} />
        )}
      </Panel>

      <Panel
        title="Component processes"
        shortcut="monitoring.processes"
        guidance="Core uptime (daemon) and app uptime (desktop host) are tracked separately because the background core can keep running after the desktop app closes. Each process row shows its own uptime. If the OS process table is unavailable, the list may be empty."
      >
        {data.processes.length === 0 ? (
          <EmptyState
            title="No component processes found"
            description={compact ? undefined : "The OS process table did not report a running ordonnanz component. The daemon itself may not be included if ps is unavailable."}
          />
        ) : (
          <ProcessTable processes={data.processes} formatBytes={formatBytes} />
        )}
      </Panel>

      <Panel title="GPU devices" shortcut="monitoring.gpu" guidance="GPU utilization and memory measured through available system tools.">
        {data.gpus.length === 0 ? (
          <EmptyState
            title="No GPU measurements available"
            description={gpuNote ?? "No supported GPU monitoring tool reported device metrics."}
          />
        ) : (
          <div className="log-table-wrap">
            <table className="ui-table routing-table">
              <caption className="ui-visually-hidden">GPU devices and measured utilization</caption>
              <thead>
                <tr>
                  <th scope="col">Device</th>
                  <th scope="col" data-align="end">Utilization</th>
                  <th scope="col" data-align="end">Memory used</th>
                  <th scope="col" data-align="end">Memory total</th>
                  <th scope="col">Source</th>
                </tr>
              </thead>
              <tbody>
                {data.gpus.map((gpu, index) => (
                  <tr key={`${gpu.name}-${index}`}>
                    <td><TruncatedText text={gpu.name} maxChars={48} /></td>
                    <td dir="ltr" data-align="end">{gpu.utilization_percent === null ? "—" : formatPercent(gpu.utilization_percent)}</td>
                    <td dir="ltr" data-align="end">{gpu.memory_used_bytes === null ? "—" : formatBytes(gpu.memory_used_bytes)}</td>
                    <td dir="ltr" data-align="end">{gpu.memory_total_bytes === null ? "—" : formatBytes(gpu.memory_total_bytes)}</td>
                    <td dir="ltr">{gpu.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
};
