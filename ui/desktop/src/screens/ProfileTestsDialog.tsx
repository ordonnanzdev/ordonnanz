import { useEffect, useRef, useState } from "react";
import { testingApi, type TestJobView } from "../daemonApi";
import { Button, Dialog, DialogActions, ErrorBanner, StatusBadge, TextField } from "../components/ui";
import { TestUrlField } from "../components/TestUrlField";
import { CONNECTION_QUICK_TESTS, DEFAULT_CONNECTION_TEST_URL, connectionTestSummary, isTerminalConnectionTest } from "../connectionTests";
import { describeFailure } from "./SettingsScreen";

type TestMode = "url" | "ping" | "combined" | "dns" | "all";
type TestRow = { profile: string; label: string; job: TestJobView };

const testLabels: Record<TestMode, string> = {
  url: "Test URL", ping: "Test ping", combined: "Test URL & ping", dns: "Test DNS", all: "Test all",
};
const suite = [
  { kind: "url", label: "URL & ping" },
  ...CONNECTION_QUICK_TESTS.filter(({ kind }) => kind !== "url"),
];

const resultText = (row: TestRow) => {
  const result = row.job.result;
  if (row.label === "URL" && result?.status_code != null && result.latency_ms != null) {
    return `HTTP ${result.status_code} in ${result.latency_ms} ms`;
  }
  return connectionTestSummary(row.job);
};

export function ProfileTestsDialog({ profiles, defaultUrl, onResult, onClose }: {
  profiles: string[];
  defaultUrl?: string;
  onResult: (profile: string, summary: string) => void;
  onClose: () => void;
}) {
  const [url, setUrl] = useState(defaultUrl ?? DEFAULT_CONNECTION_TEST_URL);
  const [dns, setDns] = useState("");
  const [rows, setRows] = useState<TestRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const operation = useRef<{ cancelled: boolean; job?: number } | null>(null);
  const stop = () => {
    const run = operation.current;
    if (!run) return;
    run.cancelled = true;
    if (run.job !== undefined) void testingApi.cancel(run.job).catch(() => undefined);
  };
  useEffect(() => stop, []);

  const run = async (mode: TestMode) => {
    if (operation.current) return;
    const checks = mode === "all" ? suite : [{
      kind: mode === "combined" ? "url" : mode,
      label: mode === "combined" ? "URL & ping" : mode === "url" ? "URL" : mode === "dns" ? "DNS" : "Ping",
    }];
    const state: { cancelled: boolean; job?: number } = { cancelled: false };
    operation.current = state;
    setError("");
    setRows([]);
    setBusy(true);
    try {
      for (const profile of profiles) {
        const results: TestRow[] = [];
        for (const check of checks) {
          if (state.cancelled) return;
          const endpoint = check.kind === "dns" ? dns.trim()
            : ["ping", "url"].includes(check.kind) ? url.trim() : "";
          let job = await testingApi.create({
            profile, kind: check.kind, ...(endpoint ? { url: endpoint } : {}),
          });
          state.job = job.id;
          if (state.cancelled) {
            void testingApi.cancel(job.id).catch(() => undefined);
            return;
          }
          while (!state.cancelled && !isTerminalConnectionTest(job.status)) {
            await new Promise((resolve) => window.setTimeout(resolve, 350));
            if (!state.cancelled) job = await testingApi.get(job.id);
          }
          if (state.cancelled) return;
          const row = { profile, label: check.label, job };
          results.push(row);
          setRows((previous) => [...previous, row]);
          state.job = undefined;
        }
        const passed = results.filter(({ job }) => job.status === "pass").length;
        onResult(profile, results.length > 1
          ? `${passed}/${results.length} passed · ${resultText(results[0])}`
          : resultText(results[0]));
      }
    } catch (failure) {
      if (!state.cancelled) setError(describeFailure(failure));
    } finally {
      operation.current = null;
      if (!state.cancelled) setBusy(false);
    }
  };

  return (
    <Dialog open title={profiles.length === 1 ? `Test profile · ${profiles[0]}` : `Test ${profiles.length} profiles`}
      size="wide" onClose={() => { stop(); onClose(); }}
      footer={<DialogActions dismiss={<Button onClick={() => { stop(); onClose(); }}>{busy ? "Cancel tests" : "Close"}</Button>}
        actions={(Object.keys(testLabels) as TestMode[]).map((mode) => (
          <Button key={mode} variant={mode === "all" ? "primary" : "secondary"} disabled={busy}
            onClick={() => { void run(mode); }}>{testLabels[mode]}</Button>
        ))} />}>
      <p className="ui-field__hint">
        Tests dial each selected profile without switching your connection. Test all includes URL and TCP ping, TCP and UDP speed, and DNS.
      </p>
      {error && <ErrorBanner message={error} />}
      <TestUrlField label="Test URL" value={url} onChange={setUrl}
        hint="Use an HTTP or HTTPS address. Ping measures how long the profile takes to open a stream to that host." />
      <TextField label="DNS resolver (optional)" ltr value={dns} disabled={busy}
        placeholder="udp://1.1.1.1:53" onChange={(event) => setDns(event.target.value)}
        hint="Enter a UDP resolver address to test it through the profile, or leave blank to use the profile’s DNS settings." />
      {busy && <p role="status">Running profile tests…</p>}
      {rows.length > 0 && (
        <ul className="profiles-diagnostics" aria-label="Profile test results">
          {rows.map((row) => (
            <li key={row.job.id}>
              <StatusBadge status={row.job.status} />
              <strong>{profiles.length > 1 ? `${row.profile} · ` : ""}{row.label}</strong>
              <span>{resultText(row)}</span>
            </li>
          ))}
        </ul>
      )}
    </Dialog>
  );
}
