import {
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { testingApi, type TestJobView, type TestRequest } from "./daemonApi";
import { describeFailure } from "./screens/SettingsScreen";

export const DEFAULT_CONNECTION_TEST_URL = "https://www.gstatic.com/generate_204";

export interface ConnectionQuickTestDefinition {
  kind: string;
  label: string;
  description: string;
}

export const CONNECTION_QUICK_TESTS: ConnectionQuickTestDefinition[] = [
  {
    kind: "url",
    label: "URL / Ping",
    description:
      "Checks whether the test URL answers through your active connection and measures latency. A good first test to confirm the connection works.",
  },
  {
    kind: "tcp_download",
    label: "TCP download",
    description:
      "Checks TCP download with one small transfer through the active connection and shows the sample rate.",
  },
  {
    kind: "tcp_upload",
    label: "TCP upload",
    description:
      "Checks TCP upload with one small transfer through the active connection and shows the sample rate.",
  },
  {
    kind: "udp_download",
    label: "UDP download",
    description:
      "Sends three UDP probes and measures the download sample from the first matching reply. Use udp://host:port for a custom echo server.",
  },
  {
    kind: "udp_upload",
    label: "UDP upload",
    description:
      "Sends three UDP probes and measures the upload sample confirmed by the first matching reply. Use udp://host:port for a custom echo server.",
  },
  {
    kind: "dns",
    label: "DNS test",
    description:
      "Resolves example.com through the profile's DNS pipeline (with a tunneled public-resolver fallback) and shows the answer and resolver.",
  },
];

const CONNECTION_TEST_TERMINAL = new Set(["pass", "fail", "cancelled", "unknown"]);

export const isTerminalConnectionTest = (status: string): boolean =>
  CONNECTION_TEST_TERMINAL.has(status);

export const connectionTestSummary = (job: TestJobView): string => {
  if (job.result?.detail) return job.result.detail;
  if (job.error) return job.error;
  return `Test is ${job.status}.`;
};

export const buildConnectionTestRequest = (kind: string, testUrl: string, profile?: string): TestRequest => {
  const trimmed = testUrl.trim();
  if (kind === "url" || kind === "ping") {
    return { kind, ...(kind === "url" && profile ? { profile } : {}), ...(trimmed ? { url: trimmed } : {}), timeout_secs: 10 };
  }
  if (kind === "udp_download" || kind === "udp_upload") {
    return {
      kind,
      ...(trimmed.toLowerCase().startsWith("udp://") ? { url: trimmed } : {}),
      timeout_secs: 15,
    };
  }
  if (kind === "dns") return { kind, timeout_secs: 10 };
  return { kind, timeout_secs: 30 };
};

interface ProfileTarget {
  profile: string;
  active: boolean;
}

interface ProfileCheck extends ProfileTarget {
  url: string;
  job?: TestJobView;
  error?: string;
}

interface ConnectionTestsContextValue {
  profileCheck?: ProfileCheck;
  lastAdvancedUrl?: string;
  results: Record<string, TestJobView>;
  activeKind: string | null;
  runningAll: boolean;
  error: string | null;
  startTest: (kind: string, testUrl: string, target?: ProfileTarget) => void;
  runAll: (testUrl: string) => Promise<void>;
  clearProfileCheck: () => void;
  clearResults: (kind?: string) => void;
}

const fallbackContext: ConnectionTestsContextValue = {
  results: {},
  activeKind: null,
  runningAll: false,
  error: null,
  startTest: () => undefined,
  runAll: async () => undefined,
  clearProfileCheck: () => undefined,
  clearResults: () => undefined,
};

const ConnectionTestsContext = createContext<ConnectionTestsContextValue>(fallbackContext);

export const useConnectionTests = (): ConnectionTestsContextValue =>
  useContext(ConnectionTestsContext);

const wait = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export const ConnectionTestsProvider = ({ children }: { children: ReactNode }) => {
  const [profileCheck, setProfileCheck] = useState<ProfileCheck>();
  const [lastAdvancedUrl, setLastAdvancedUrl] = useState<string>();
  const [results, setResults] = useState<Record<string, TestJobView>>({});
  const [activeKind, setActiveKind] = useState<string | null>(null);
  const [runningAll, setRunningAll] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const busyRef = useRef(false);
  const aliveRef = useRef(true);

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  const storeResult = (kind: string, job: TestJobView) => {
    if (!aliveRef.current) return;
    setResults((previous) => ({ ...previous, [kind]: job }));
  };

  const pollJob = async (id: number): Promise<TestJobView> => {
    try {
      return await testingApi.get(id);
    } catch (failure) {
      const listed = await testingApi.list();
      const found = listed.jobs.find((job) => job.id === id);
      if (found) return found;
      throw failure;
    }
  };

  const runOne = async (kind: string, testUrl: string, target?: ProfileTarget): Promise<TestJobView | null> => {
    if (!aliveRef.current) return null;
    setActiveKind(target ? "profile_url" : kind);
    const record = (job?: TestJobView) => {
      if (!aliveRef.current) return;
      if (target) setProfileCheck({ ...target, url: testUrl.trim(), job });
      else if (job) storeResult(kind, job);
      else setError(null);
    };
    record();
    const created = await testingApi.create(buildConnectionTestRequest(kind, testUrl, target?.profile));
    record(created);
    let current = created;
    let failures = 0;
    while (!isTerminalConnectionTest(current.status)) {
      await wait(200);
      try {
        current = await pollJob(created.id);
        failures = 0;
      } catch (failure) {
        failures += 1;
        if (failures >= 15) throw failure;
        continue;
      }
      record(current);
    }
    return current;
  };

  const startTest = (kind: string, testUrl: string, target?: ProfileTarget) => {
    if (busyRef.current) return;
    busyRef.current = true;
    if (!target) setLastAdvancedUrl(testUrl);
    void (async () => {
      try {
        await runOne(kind, testUrl, target);
      } catch (failure) {
        if (!aliveRef.current) return;
        const message = describeFailure(failure);
        if (target) setProfileCheck({ ...target, url: testUrl.trim(), error: message });
        else setError(message);
      } finally {
        busyRef.current = false;
        if (aliveRef.current) setActiveKind(null);
      }
    })();
  };

  const runAll = async (testUrl: string) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setLastAdvancedUrl(testUrl);
    setRunningAll(true);
    setError(null);
    try {
      for (const test of CONNECTION_QUICK_TESTS) {
        if (!aliveRef.current) break;
        await runOne(test.kind, testUrl);
      }
    } catch (failure) {
      if (aliveRef.current) setError(describeFailure(failure));
    } finally {
      busyRef.current = false;
      if (aliveRef.current) {
        setRunningAll(false);
        setActiveKind(null);
      }
    }
  };

  const clearProfileCheck = () => {
    if (!busyRef.current) setProfileCheck(undefined);
  };

  const clearResults = (kind?: string) => {
    if (busyRef.current) return;
    if (kind === undefined) {
      setResults({});
      setError(null);
      return;
    }
    setResults((previous) => {
      const next = { ...previous };
      delete next[kind];
      return next;
    });
  };

  return (
    <ConnectionTestsContext.Provider
      value={{
        profileCheck, lastAdvancedUrl, results, activeKind, runningAll, error, startTest, runAll, clearProfileCheck, clearResults,
      }}
    >
      {children}
    </ConnectionTestsContext.Provider>
  );
};
