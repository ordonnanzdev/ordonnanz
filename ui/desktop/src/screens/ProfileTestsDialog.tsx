import { useEffect, useState } from "react";
import { settingsApi, statusApi, type ProfileTestPath } from "../daemonApi";
import type { StatusResponse } from "../bridge/types";
import { Button, Dialog, DialogActions, ErrorBanner, StatusBadge, TextField } from "../components/ui";
import { TestUrlField } from "../components/TestUrlField";
import { DEFAULT_CONNECTION_TEST_URL } from "../connectionTests";
import {
  cancelProfileTests, clearFinishedProfileTests, hasFinishedProfileTest,
  runProfileTests, useProfileTests, type ProfileTestMode,
  type ProfileTestResult,
} from "../profileTests";
import { describeFailure } from "./SettingsScreen";

const testLabels: Record<ProfileTestMode, string> = {
  url: "Test URL", ping: "Test ping", combined: "Test URL & ping", dns: "Test DNS", all: "Test all",
};
const checkStatusLabels: Readonly<Record<string, string>> = {
  unknown: "Inconclusive", pass: "Passed", fail: "Failed", cancelled: "Cancelled",
};

export function ProfileTestChecks({ result }: { result: ProfileTestResult }) {
  if (!result.checks.length) return null;
  return <>
    {result.networkPath && <p className="ui-field__hint">
      {result.networkPath === "vpn" ? "Current VPN" : "Direct internet"}
    </p>}
    <ul className="profiles-diagnostics profiles-test-detail" aria-label="Profile test results">
      {result.checks.map(({ label, status, detail }) => (
        <li key={label}>
          <strong>{label}</strong>{" "}
          <StatusBadge status={checkStatusLabels[status] ?? status}
            tone={status === "unknown" ? "warning" : undefined} />{" "}
          <span className="profiles-test-check-message">{detail}</span>
        </li>
      ))}
    </ul>
  </>;
}

export function ProfileTestsDialog({ profiles, defaultUrl, stayOpen = false, onClose }: {
  profiles: string[];
  defaultUrl?: string;
  stayOpen?: boolean;
  onClose: () => void;
}) {
  const { running, cancelling, results } = useProfileTests();
  const [startedHere, setStartedHere] = useState(false);
  const [connection, setConnection] = useState<StatusResponse | null>(null);
  const [networkPath, setNetworkPath] = useState<ProfileTestPath>();
  const [directBlocked, setDirectBlocked] = useState(false);
  const [url, setUrl] = useState(defaultUrl ?? DEFAULT_CONNECTION_TEST_URL);
  const [dns, setDns] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    let alive = true;
    void statusApi.status().then((status) => {
      if (alive) setConnection(status);
    }).catch((failure) => {
      if (alive) setError(describeFailure(failure));
    });
    void settingsApi.get().then(({ settings }) => {
      if (alive) setDirectBlocked(settings.connection.kill_switch === true || settings.connection.mode === "native");
    }).catch(() => undefined);
    return () => { alive = false; };
  }, []);

  const connected = connection?.state === "active";
  const activeProfileSelected = connected && profiles.includes(connection.profile ?? "");
  const vpnHint = activeProfileSelected
    ? profiles.length === 1
      ? "Test traffic through your active VPN connection."
      : "Use the active VPN connection for its own test and to reach the other profile servers."
    : "Reach the selected profile servers through your active VPN connection.";
  const changing = connection?.state === "starting" || connection?.state === "stopping" || connection?.reconnect_pending;
  const canRun = connection && !changing && (!connected || (networkPath && !(networkPath === "direct" && directBlocked)));

  const run = (mode: ProfileTestMode) => {
    if (!connection || !canRun || running) return;
    void runProfileTests({ profiles, mode, url, dns, connection, networkPath });
    if (stayOpen) setStartedHere(true);
    else onClose();
  };

  const inlineResult = stayOpen ? results.get(profiles[0]) : undefined;

  return (
    <Dialog open title={profiles.length === 1 ? `Test profile · ${profiles[0]}` : `Test ${profiles.length} profiles`}
      size="wide" onClose={onClose}
      footer={<DialogActions dismiss={<Button onClick={onClose}>Close</Button>}
        actions={running && startedHere ? <Button disabled={cancelling} onClick={cancelProfileTests}>Cancel tests</Button>
          : (Object.keys(testLabels) as ProfileTestMode[]).map((mode) => (
          <Button key={mode} variant={mode === "all" ? "primary" : "secondary"} disabled={running || !canRun}
            onClick={() => run(mode)}>{testLabels[mode]}</Button>
        ))} />}>
      <p className="ui-field__hint">
        Tests run in the background without switching your connection. Follow progress and results in Profiles. Test all includes URL and TCP ping, TCP and UDP speed, and DNS.
      </p>
      {running && <p role="status">{startedHere ? "Running profile tests…" : "Profile tests are already running. Follow progress in Profiles."}</p>}
      {error && <ErrorBanner message={error} />}
      {!connection && !error && <p role="status">Checking the current connection…</p>}
      {changing && <p role="status">Wait for the connection to settle, then reopen this test.</p>}
      {connected && (
        <fieldset className="profile-test-path" disabled={running}>
          <legend>Which network should this test use?</legend>
          <label>
            <input type="radio" name="profile-test-path" checked={networkPath === "direct"}
              disabled={directBlocked} onChange={() => setNetworkPath("direct")} />
            <span><strong>Use direct internet</strong>
              <span className="ui-field__hint">{directBlocked
                ? "Direct tests are unavailable with the current connection protection."
                : "Reach the profile server from your physical network. Your current VPN stays connected."}</span>
            </span>
          </label>
          <label>
            <input type="radio" name="profile-test-path" checked={networkPath === "vpn"}
              onChange={() => setNetworkPath("vpn")} />
            <span><strong>Use current VPN</strong>
              <span className="ui-field__hint">{vpnHint}</span>
            </span>
          </label>
        </fieldset>
      )}
      <TestUrlField label="Test URL" value={url} onChange={setUrl}
        hint="Use an HTTP or HTTPS address. Ping measures how long the profile takes to open a stream to that host." />
      <TextField label="DNS resolver (optional)" ltr value={dns} disabled={running}
        placeholder="udp://1.1.1.1:53" onChange={(event) => setDns(event.target.value)}
        hint="Enter a UDP resolver address to test it through the profile, or leave blank to use the profile’s DNS settings." />
      {!startedHere && inlineResult?.checks.length ? <p className="ui-field__hint">Latest result for this profile</p> : null}
      {inlineResult?.error && <ErrorBanner message={inlineResult.error} />}
      {inlineResult?.status === "cancelled" && <p role="status">Tests cancelled.</p>}
      {inlineResult && <ProfileTestChecks result={inlineResult} />}
      {hasFinishedProfileTest(inlineResult) && (
        <div className="ui-actions-end">
          <Button size="sm" onClick={() => clearFinishedProfileTests([profiles[0]])}>Clear test result</Button>
        </div>
      )}
    </Dialog>
  );
}
