import { useSyncExternalStore } from "react";
import type { StatusResponse } from "./bridge/types";
import { CONNECTION_QUICK_TESTS, connectionTestSummary, isTerminalConnectionTest } from "./connectionTests";
import { statusApi, testingApi, type ProfileTestPath, type TestJobView } from "./daemonApi";
import { describeFailure } from "./screens/SettingsScreen";

export type ProfileTestMode = "url" | "ping" | "combined" | "dns" | "all";

export interface ProfileTestResult {
  status: "queued" | "running" | "finished" | "interrupted" | "cancelled";
  checks: { label: string; status: string; summary: string; detail: string }[];
  total: number;
  networkPath?: ProfileTestPath;
  error?: string;
}

interface TestOptions {
  profiles: string[];
  mode: ProfileTestMode;
  url: string;
  dns: string;
  connection: StatusResponse;
  networkPath?: ProfileTestPath;
}

interface TestSnapshot {
  results: ReadonlyMap<string, ProfileTestResult>;
  running: boolean;
  cancelling: boolean;
  completed: number;
  total: number;
  error?: string;
}

const checkForMode = {
  url: { kind: "url", label: "URL" },
  ping: { kind: "ping", label: "Ping" },
  combined: { kind: "url", label: "URL & ping" },
  dns: { kind: "dns", label: "DNS" },
};
const suite = [checkForMode.combined, ...CONNECTION_QUICK_TESTS.filter(({ kind }) => kind !== "url")];

function describeCheck(label: string, job: TestJobView) {
  const { result } = job;
  const detail = connectionTestSummary(job);
  const summary = label === "URL" && result?.status_code != null && result.latency_ms != null
    ? `HTTP ${result.status_code} in ${result.latency_ms} ms`
    : detail;
  return { label, status: job.status, summary, detail };
}

const empty: TestSnapshot = { results: new Map(), running: false, cancelling: false, completed: 0, total: 0 };
let snapshot = empty;
const listeners = new Set<() => void>();
interface TestOperation {
  cancelled: boolean;
}

let operation: TestOperation | undefined;

function publish(patch: Partial<TestSnapshot>) {
  snapshot = { ...snapshot, ...patch };
  listeners.forEach((listener) => listener());
}

function updateResult(profile: string, patch: Partial<ProfileTestResult>) {
  const result = snapshot.results.get(profile);
  if (!result) return;
  const results = new Map(snapshot.results);
  results.set(profile, { ...result, ...patch });
  publish({ results });
}

const sameConnection = (expected: StatusResponse, current: StatusResponse) =>
  current.state === expected.state && current.profile === expected.profile &&
  current.since === expected.since && current.generation === expected.generation &&
  !current.reconnect_pending;

const cancelJob = (id: number) => testingApi.cancel(id).catch(() => undefined);

export async function runProfileTests({ profiles, mode, url, dns, connection, networkPath }: TestOptions) {
  if (operation || !profiles.length) return;
  const state: TestOperation = { cancelled: false };
  operation = state;
  const checks = mode === "all" ? suite : [checkForMode[mode]];
  const results = new Map(snapshot.results);
  for (const profile of profiles) {
    results.set(profile, {
      status: "queued", checks: [], total: checks.length,
      networkPath: connection.state === "active" ? networkPath : undefined,
    });
  }
  publish({ running: true, cancelling: false, results, total: profiles.length, completed: 0, error: undefined });
  try {
    for (const profile of profiles) {
      if (state.cancelled) break;
      updateResult(profile, { status: "running" });
      const outcomes: ProfileTestResult["checks"] = [];
      for (const { kind, label } of checks) {
        if (state.cancelled || !snapshot.results.has(profile)) break;
        // A later check must use the same connection the user approved.
        const current = await statusApi.status();
        if (state.cancelled || !snapshot.results.has(profile)) break;
        if (!sameConnection(connection, current)) {
          throw new Error("The connection changed. Review the network path and start the test again.");
        }
        const endpoint = kind === "dns" ? dns.trim() : kind === "url" || kind === "ping" ? url.trim() : "";
        let id: number | undefined;
        try {
          let job = await testingApi.create({
            profile, kind,
            ...(connection.state === "active" ? { network_path: networkPath } : {}),
            ...(endpoint ? { url: endpoint } : {}),
          });
          id = job.id;
          while (!state.cancelled && snapshot.results.has(profile) && !isTerminalConnectionTest(job.status)) {
            await new Promise((resolve) => setTimeout(resolve, 350));
            if (!state.cancelled && snapshot.results.has(profile)) job = await testingApi.get(job.id);
          }
          if (state.cancelled || !snapshot.results.has(profile)) {
            if (!isTerminalConnectionTest(job.status)) await cancelJob(job.id);
            break;
          }
          outcomes.push(describeCheck(label, job));
        } catch (failure) {
          if (id !== undefined) await cancelJob(id);
          if (state.cancelled || !snapshot.results.has(profile)) break;
          const detail = describeFailure(failure);
          outcomes.push({ label, status: "unknown", summary: detail, detail });
        }
        updateResult(profile, { checks: [...outcomes] });
      }
      if (!state.cancelled) {
        updateResult(profile, { status: "finished" });
        publish({ completed: snapshot.completed + 1 });
      }
    }
  } catch (failure) {
    publish({ error: describeFailure(failure) });
  } finally {
    const results = new Map(snapshot.results);
    for (const profile of profiles) {
      const row = results.get(profile);
      if (row && (row.status === "running" || row.status === "queued")) {
        results.set(profile, { ...row, status: state.cancelled ? "cancelled" : "interrupted", error: snapshot.error });
      }
    }
    operation = undefined;
    publish({ results, running: false, cancelling: false });
  }
}

export function cancelProfileTests() {
  if (!operation || operation.cancelled) return;
  operation.cancelled = true;
  publish({ cancelling: true });
}

export function clearProfileTestResult(profile: string) {
  if (!snapshot.results.has(profile)) return;
  const results = new Map(snapshot.results);
  results.delete(profile);
  publish({ results });
}

export function hasFinishedProfileTest(result?: ProfileTestResult) {
  return result !== undefined && result.status !== "queued" && result.status !== "running";
}

export function clearFinishedProfileTests(profiles: string[]) {
  const results = new Map(snapshot.results);
  for (const profile of profiles) {
    if (hasFinishedProfileTest(results.get(profile))) results.delete(profile);
  }
  if (results.size === snapshot.results.size) return;
  const error = snapshot.running || [...results.values()].some((result) => result.error === snapshot.error)
    ? snapshot.error : undefined;
  publish({ results, error });
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function useProfileTests() {
  return useSyncExternalStore(subscribe, () => snapshot, () => snapshot);
}
