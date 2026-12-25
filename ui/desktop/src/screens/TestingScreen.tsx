import { notify } from "../notifications";
import { useEffect, useMemo, useState } from "react";
import { testingApi, type TestJobView, type TestListResponse, type TestRequest } from "../daemonApi";
import { useI18n } from "../i18n";
import { useDesktopLayout } from "../desktopLayout";
import {
  Button,
  EmptyState,
  ErrorBanner,
  KeyValue,
  Panel,
  SelectField,
  StatusBadge,
  TextField,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { TestUrlField } from "../components/TestUrlField";
import { describeFailure } from "./SettingsScreen";
import { shouldPoll } from "../polling";

export const TERMINAL_STATUSES = new Set(["pass", "fail", "cancelled", "unknown"]);

export const isTerminalTest = (status: string): boolean => TERMINAL_STATUSES.has(status);

export const testKindLabel = (kind: string): string =>
  ({
    url: "URL test",
    latency: "Latency",
    ping: "Ping (TCP)",
    exit_ip: "Exit IP (STUN)",
    speed: "Speed",
    tcp_download: "TCP download",
    tcp_upload: "TCP upload",
    udp_download: "UDP download",
    udp_upload: "UDP upload",
    dns: "DNS test",
    services: "Service checks",
    compound: "Compound test",
  })[kind] ?? kind;

export const outcomeSummary = (job: TestJobView): string => {
  if (job.result?.detail) return job.result.detail;
  if (job.error) return job.error;
  if (!isTerminalTest(job.status)) return `Job is ${job.status}`;
  return `No detail (${job.status})`;
};

export interface TestingScreenProps {
  active?: boolean;
  initial?: TestListResponse;
  defaultUrl?: string;
  defaultTimeout?: number;
  defaultServices?: string[];
}

const SERVICE_CHOICES = ["dns", "stun", "canary", "latency", "exit_ip", "services"];

// The daemon keeps its own history. Hide results from this desktop session only.
let dismissedJobs: ReadonlySet<string> = new Set();

const jobKey = (job: TestJobView) => JSON.stringify([job.id, job.created_at, job.kind]);

export const TestingScreen = ({
  active = true,
  initial,
  defaultUrl = "https://www.gstatic.com/generate_204",
  defaultTimeout = 10,
  defaultServices = ["dns", "stun", "canary"],
}: TestingScreenProps) => {
  const { t } = useI18n();
  const { layout } = useDesktopLayout();
  const [jobs, setJobs] = useState<TestJobView[]>(initial?.jobs ?? []);
  const [dismissed, setDismissed] = useState(dismissedJobs);
  const visibleJobs = useMemo(() => jobs.filter((job) => !dismissed.has(jobKey(job))), [jobs, dismissed]);
  const [concurrency, setConcurrency] = useState(initial?.concurrency ?? 4);
  const [kind, setKind] = useState("url");
  const [url, setUrl] = useState(defaultUrl);
  const [timeoutSecs, setTimeoutSecs] = useState(defaultTimeout);
  const [services, setServices] = useState<string[]>(defaultServices);
  const [selectedId, setSelectedId] = useState<number | null>(initial?.jobs[initial.jobs.length - 1]?.id ?? null);
  const [loading, setLoading] = useState(!initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = async () => {
    const response = await testingApi.list();
    setJobs(response.jobs);
    setConcurrency(response.concurrency);
    return response;
  };

  useEffect(() => {
    if (initial || !active) return;
    let alive = true;
    testingApi
      .list()
      .then((response) => {
        if (!alive) return;
        setJobs(response.jobs);
        setConcurrency(response.concurrency);
        setSelectedId((previous) => previous ?? response.jobs[response.jobs.length - 1]?.id ?? null);
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => { alive = false; };
  }, [initial, active]);

  useEffect(() => {
    if (initial || !active) return;
    if (!jobs.some((job) => !isTerminalTest(job.status))) return;
    const timer = setInterval(() => {
      if (!shouldPoll()) return;
      refresh().catch((failure) => setError(describeFailure(failure)));
    }, 1000);
    return () => clearInterval(timer);
  }, [jobs, initial, active]);

  const selected = useMemo(
    () => visibleJobs.find((job) => job.id === selectedId) ?? visibleJobs.at(-1) ?? null,
    [visibleJobs, selectedId],
  );

  const act = async (operation: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await operation();
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setBusy(false);
    }
  };

  const startTest = () => {
    const isUdpKind = kind === "udp_download" || kind === "udp_upload";
    const request: TestRequest = {
      kind,
      timeout_secs: timeoutSecs,
      ...(kind === "url" || kind === "latency" || kind === "compound" || kind === "ping"
        ? { url }
        : isUdpKind && url.trim().toLowerCase().startsWith("udp://")
          ? { url: url.trim() }
          : {}),
      ...(kind === "services" || kind === "compound" ? { services } : {}),
    };
    void act(async () => {
      const created = await testingApi.create(request);
      setSelectedId(created.id);
      notify(`Queued ${testKindLabel(kind)} test #${created.id}.`);
      await refresh();
    });
  };

  const cancelTest = (id: number) =>
    void act(async () => {
      await testingApi.cancel(id);
      notify(`Cancelled test #${id}.`);
      await refresh();
    });

  const clearFinishedJobs = (candidates: TestJobView[]) => {
    const next = new Set(dismissedJobs);
    for (const job of candidates) {
      if (isTerminalTest(job.status)) next.add(jobKey(job));
    }
    dismissedJobs = next;
    setDismissed(next);
  };

  if (loading) {
    return <Panel title={t("nav.testing")}><p role="status">Loading network tests…</p></Panel>;
  }

  return (
    <div className="testing-screen">
      {error && <ErrorBanner message={error} />}

      <Panel
        className="testing-form-panel"
        title={t("nav.testing")}
        shortcut="testing.form"
        guidance={`Tunnel-aware network tests with bounded concurrency (${concurrency}). Results report unknown rather than faking success when transport is unsupported.`}
        actions={<Button shortcut="testing.refresh" onClick={() => { void act(async () => { await refresh(); }); }}>{t("common.refresh")}</Button>}
      >
        <div className="testing-form">
          <SelectField label="Test kind" shortcut="testing.kind" value={kind} onChange={(event) => setKind(event.target.value)}>
            <option value="url">URL test</option>
            <option value="latency">Latency</option>
            <option value="ping">Ping (TCP)</option>
            <option value="exit_ip">Exit IP (STUN)</option>
            <option value="tcp_download">TCP download</option>
            <option value="tcp_upload">TCP upload</option>
            <option value="udp_download">UDP download</option>
            <option value="udp_upload">UDP upload</option>
            <option value="dns">DNS test</option>
            <option value="speed">Speed (legacy; choose TCP/UDP above)</option>
            <option value="services">Service checks</option>
            <option value="compound">Compound test</option>
          </SelectField>
          <TextField
            label="Timeout (seconds)"
            shortcut="testing.timeout"
            type="number"
            min={1}
            max={120}
            value={timeoutSecs}
            onChange={(event) => setTimeoutSecs(Number(event.target.value))}
          />
        </div>
        {(kind === "url" ||
          kind === "latency" ||
          kind === "compound" ||
          kind === "ping" ||
          kind === "udp_download" ||
          kind === "udp_upload") && (
          <TestUrlField
            className="testing-url-field"
            shortcut="testing.url"
            presetShortcut="testing.preset"
            label={kind === "udp_download" || kind === "udp_upload" ? "UDP echo endpoint" : "Test URL"}
            value={url}
            onChange={setUrl}
            placeholder={kind === "udp_download" || kind === "udp_upload" ? "udp://host:port" : "https://www.gstatic.com/generate_204"}
            hint={
              kind === "udp_download" || kind === "udp_upload"
                ? layout === "compact" ? "Optional: udp://host:port."
                  : "UDP tests use the built-in STUN round-trip by default; choose Custom URL to enter a udp://host:port echo endpoint."
                : layout === "detailed"
                  ? "URL tests time the website’s reply through the active profile. Ping only times opening the TCP stream."
                  : undefined
            }
          />
        )}
        {(kind === "services" || kind === "compound") && (
          <fieldset className="testing-services">
            <legend className="ui-field__label">Service checks</legend>
            <div className="settings-checks">
              {SERVICE_CHOICES.map((service) => (
                <label key={service} className="settings-check">
                  <input
                    type="checkbox"
                    checked={services.includes(service)}
                    onChange={(event) =>
                      setServices((current) =>
                        event.target.checked
                          ? [...current, service]
                          : current.filter((item) => item !== service),
                      )
                    }
                  />
                  <span>{service}</span>
                </label>
              ))}
            </div>
          </fieldset>
        )}
        <div className={layout === "compact" ? "ui-actions-end ui-action-footer" : "ui-actions-end"}>
          <Button variant="primary" shortcut="testing.run" loading={busy} onClick={startTest} disabled={busy || (kind === "url" && !url.trim())}>
            Run test
          </Button>
        </div>
      </Panel>

      <div className={`testing-layout${selected ? " testing-layout--with-result" : ""}`}>
        <Panel className="testing-jobs-panel" title={`Test jobs (${visibleJobs.length})`} shortcut="testing.jobs"
          guidance="Queued, running and finished tests. Clearing finished jobs removes them from this desktop view."
          actions={visibleJobs.some((job) => isTerminalTest(job.status)) &&
            <Button onClick={() => clearFinishedJobs(visibleJobs)}>Clear finished jobs</Button>}>
          {visibleJobs.length === 0 ? (
            <EmptyState title="No test jobs yet"
              description={layout === "detailed" ? "Run a URL, exit IP or service test to inspect results." : undefined} />
          ) : (
            <div className="log-table-wrap">
              <table className="ui-table log-table testing-jobs-table">
                <caption className="ui-visually-hidden">Network test jobs</caption>
                <colgroup><col /><col /><col /><col /><col /></colgroup>
                <thead>
                  <tr>
                    <th scope="col">#</th>
                    <th scope="col">Kind</th>
                    <th scope="col">Status</th>
                    <th scope="col">Summary</th>
                    <th scope="col" className="ui-cell-actions">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleJobs.map((job) => (
                    <tr key={job.id} className={job.id === selected?.id ? "profiles-row--selected" : undefined}>
                      <td>
                        <button
                          type="button"
                          className="profiles-name-button"
                          onClick={() => setSelectedId(job.id)}
                        >
                          {job.id}
                        </button>
                      </td>
                      <td>{testKindLabel(job.kind)}</td>
                      <td><StatusBadge status={job.status} /></td>
                      <td><TruncatedText text={outcomeSummary(job)} maxChars={90} /></td>
                      <td className="ui-cell-actions">
                        {isTerminalTest(job.status) ? (
                          <Button size="sm" aria-label={`Clear test job #${job.id}`}
                            onClick={() => clearFinishedJobs([job])}>Clear</Button>
                        ) : (
                          <Button size="sm" disabled={busy} onClick={() => cancelTest(job.id)}>Cancel</Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        {selected && (
          <Panel className="testing-result-panel" title={`Result: job #${selected.id}`} shortcut="testing.result" description={`${testKindLabel(selected.kind)} · ${selected.status}`}>
            <dl className="connection-metrics__grid">
              <KeyValue label="Status"><StatusBadge status={selected.status} /></KeyValue>
              <KeyValue label="Latency">
                <span dir="ltr">{selected.result?.latency_ms != null ? `${selected.result.latency_ms} ms` : "—"}</span>
              </KeyValue>
              <KeyValue label="HTTP status">
                <span dir="ltr">{selected.result?.status_code ?? "—"}</span>
              </KeyValue>
              <KeyValue label="Exit IP">
                <span dir="ltr">{selected.result?.exit_ip ?? "—"}</span>
              </KeyValue>
              <KeyValue label="Download">
                <span dir="ltr">{selected.result?.download_bps != null ? `${selected.result.download_bps} bps` : "—"}</span>
              </KeyValue>
              <KeyValue label="Upload">
                <span dir="ltr">{selected.result?.upload_bps != null ? `${selected.result.upload_bps} bps` : "—"}</span>
              </KeyValue>
            </dl>
            {selected.error && <ErrorBanner message={selected.error} />}
            {selected.result && (
              <p className="ui-field__hint">{selected.result.detail}</p>
            )}
            {selected.result && selected.result.service_results.length > 0 && (
              <ul className="profiles-diagnostics" aria-label="Service check results">
                {selected.result.service_results.map((service) => (
                  <li key={service.name}>
                    <StatusBadge status={`${service.name}: ${service.status}`}
                      tone={service.status === "pass" ? "success" : service.status === "fail" ? "danger" : "warning"} />
                    {service.detail}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        )}
      </div>
    </div>
  );
};
