import { notify } from "../notifications";
import { useEffect, useRef, useState } from "react";
import {
  profilesApi,
  recoveryApi,
  settingsApi,
  statusApi,
  type CapabilityView,
  type ProfileGroupView,
  type ProxyStatusResponse,
} from "../daemonApi";
import {
  CONNECTION_QUICK_TESTS,
  DEFAULT_CONNECTION_TEST_URL,
  connectionTestSummary,
  useConnectionTests,
} from "../connectionTests";
export {
  CONNECTION_QUICK_TESTS,
  DEFAULT_CONNECTION_TEST_URL,
  buildConnectionTestRequest,
  connectionTestSummary,
  isTerminalConnectionTest,
} from "../connectionTests";
import type { ProfileView, StatusResponse } from "../bridge/types";
import {
  nativeExtensionStatus,
  nativeOpenSystemSettings,
  type CoreUpdateStatus,
  type NativeExtensionStatus,
} from "../bridge/client";
import { readOnReopen, shouldPoll } from "../polling";
import { TruncatedText } from "../components/TruncatedText";
import { PostQuantumConnection } from "../postQuantum";
import { useI18n } from "../i18n";
import {
  describeRecoveryFinding,
  RECOVERY_DISMISS_EVENT,
  RECOVERY_REVIEW_EVENT,
  setRecoverySessionActive,
} from "../components/RecoveryConfirmDialog";
import {
  RecoverySessionDialog,
  type RecoveryLogTone,
  type RecoverySessionState,
} from "../components/RecoverySessionDialog";
import {
  DialogPresence,
  Badge,
  Button,
  Dialog,
  DialogActions,
  EmptyState,
  ErrorBanner,
  KeyValue,
  LiveRegion,
  Panel,
  SelectField,
  StatusBadge,
  TextField,
} from "../components/ui";
import { SharePanel } from "../share";
import { TestUrlField } from "../components/TestUrlField";
import { ProfileImportDialog } from "./ProfileImportDialog";
import { ProfileTestsDialog } from "./ProfileTestsDialog";
import { describeFailure } from "./SettingsScreen";
import { useUiMode } from "../uiMode";
import { useDesktopLayout } from "../desktopLayout";
import type { ScreenId } from "../navigation";
import { CoreUpdateNotice } from "./CoreUpdateNotice";
import { PROFILES_CHANGED_EVENT } from "../components/SidebarProfiles";
import {
  TRAFFIC_RATE_STALE_MS,
  expireTrafficRates,
  readTrafficCounters,
  resolveRouteFlow,
  routeFlowNote,
  routePacketCount,
  sampleTrafficRates,
  trafficRatesEqual,
  type ConnectionRouteKind,
  type TrafficRates,
  type TrafficSampler,
} from "../connectionTraffic";
export type { ConnectionRouteKind } from "../connectionTraffic";
import { Icon, type IconName } from "../components/Icon";
import {
  connectionModeCapabilityIssue,
  connectionModeForPlatform,
  connectionModeOption,
  connectionModeOptionsForPlatform,
  nativeMacSetupIssue,
  nativeMacSetupReady,
} from "../connectionModes";
import { currentPlatform } from "../platform";
import { preferredConnectionProfile } from "../connectionProfile";
export { preferredConnectionProfile } from "../connectionProfile";
import {
  dismissTip,
  readDismissedTips,
  tipForMode,
  type TipDefinition,
} from "../tips";

export interface ConnectionScreenProps {
  initialStatus?: StatusResponse;
  initialProfiles?: ProfileView[];
  initialGroups?: ProfileGroupView[];
  initialAdvancedTestsOpen?: boolean;
  initialProxy?: ProxyStatusResponse;
  initialCapabilities?: CapabilityView[];
  initialMode?: string;
  initialDismissedTips?: string[];
  initialCoreUpdate?: CoreUpdateStatus;
  requestedProfile?: { name: string; nonce: number } | null;
  onOpenPermissions?: () => void;
  onNavigate?: (screen: ScreenId) => void;
}

function isWebTestUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password;
  } catch {
    return false;
  }
}

export type ConnectionPhase = "idle" | "starting" | "active" | "stopping" | "error";

type ConnectionAction = "up" | "down" | "recover";

export const reconcileCleanupError = (error: string | null, status: StatusResponse): string | null => {
  const pending = "Tunnel cleanup could not be confirmed";
  if (!error?.startsWith("ETUNNELCLEANUP:") && !error?.startsWith(`EBUSY: ${pending}`)) return error;
  const reason = status.last_exit_reason ?? "";
  if (reason.includes(pending)) return error;
  if (status.state === "active") return null;
  const confirmed = ["down requested", "forced down", "Tunnel cleanup confirmed after automatic recovery"];
  return status.state === "idle" && confirmed.includes(reason) ? null : error;
};

export const connectionPhase = (status: StatusResponse, busyAction: ConnectionAction | null): ConnectionPhase => {
  if (busyAction === "down" || busyAction === "recover" || status.state === "stopping") return "stopping";
  if (busyAction === "up" || status.state === "starting") return "starting";
  if (status.state === "active") return "active";
  if (status.state === "error") return "error";
  return "idle";
};

export type RecoveryReconnectPlan =
  | { reconnect: false }
  | { reconnect: true; profile?: string };

/** Emergency recovery reconnects Optimizer or the remembered/selected profile after cleanup. */
export const planRecoveryReconnect = (
  status: StatusResponse,
  selectedProfile: string,
  optimizerMode: boolean,
): RecoveryReconnectPlan => {
  if (optimizerMode) return { reconnect: true };
  const profile = status.profile ?? (selectedProfile.trim() || status.last_profile || null);
  return profile ? { reconnect: true, profile } : { reconnect: false };
};

export const connectionHeadline = (phase: ConnectionPhase): string => {
  switch (phase) {
    case "active":
      return "Connected";
    case "starting":
      return "Connecting";
    case "stopping":
      return "Disconnecting — the daemon is restoring system state…";
    case "error":
      return "Connection needs attention. Check the core and network settings.";
    default:
      return "Ready to connect";
  }
};

export const connectionRouteKind = (modeId: string): ConnectionRouteKind => {
  if (modeId === "optimizer") return "direct";
  const option = connectionModeOption(modeId);
  if (option.usesTun) return "tunnel";
  if (option.usesLocalProxy) return "proxy";
  return "unknown";
};

export const connectionRouteCaption = ({
  kind,
  phase,
  waitingToReconnect,
  unreachable,
}: {
  kind: ConnectionRouteKind;
  phase: ConnectionPhase;
  waitingToReconnect: boolean;
  unreachable: boolean;
}): string => {
  if (phase === "error" || unreachable) {
    return waitingToReconnect
      ? "Reconnecting automatically; the route is not active yet."
      : "The route is not active because the connection needs attention.";
  }
  if (phase === "starting") return "Connecting: waiting for the core to finish setting up the route.";
  if (phase === "stopping") return "Disconnecting: restoring system network state.";
  if (phase !== "active") return "Not connected. No traffic is routed through a tunnel.";
  switch (kind) {
    case "direct":
      return "Optimizer only routes every flow directly without a VPN tunnel.";
    case "proxy":
      return "Proxy-only mode: apps that use the local proxy follow the route through the tunnel; other apps connect directly.";
    case "tunnel":
      return "Tunnel route is active for device traffic.";
    default:
      return "Route state is unknown: the core did not report how this mode routes traffic.";
  }
};

const routePackets = (count: number) => (
  Array.from({ length: count }, (_, index) => <span className="connection-route__packet" key={index} />)
);

const ConnectionRoute = ({
  kind,
  phase,
  waitingToReconnect,
  unreachable,
  rates,
  activeConnections,
}: {
  kind: ConnectionRouteKind;
  phase: ConnectionPhase;
  waitingToReconnect: boolean;
  unreachable: boolean;
  rates: TrafficRates | null;
  activeConnections?: number;
}) => {
  const routeRef = useRef<HTMLDivElement>(null);
  const [offscreen, setOffscreen] = useState(false);
  useEffect(() => {
    const node = routeRef.current;
    if (!node || typeof IntersectionObserver === "undefined") return;
    const observer = new IntersectionObserver(
      (entries) => {
        const entry = entries[entries.length - 1];
        if (entry) setOffscreen(!entry.isIntersecting);
      },
      { threshold: 0.05 },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  const state = unreachable || phase === "error"
    ? "error"
    : phase === "active"
      ? "active"
      : phase === "starting"
        ? "starting"
        : phase === "stopping"
          ? "stopping"
          : "idle";
  const caption = connectionRouteCaption({ kind, phase, waitingToReconnect, unreachable });
  const activeRoute = state === "active" && !unreachable;
  const reconnecting = waitingToReconnect && !activeRoute && state !== "stopping";
  const flow = resolveRouteFlow(kind, phase, rates, activeRoute);
  const flowNote = routeFlowNote(flow, activeRoute);
  const upCount = routePacketCount(flow.rates.up, activeConnections);
  const downCount = routePacketCount(flow.rates.down, activeConnections);
  const node = (id: string, icon: IconName, label: string, active = false) => (
    <div key={id} className={`connection-route__node${active ? " connection-route__node--active" : ""}`}>
      <span className="connection-route__icon">
        <Icon name={icon} size={22} />
      </span>
      <span className="connection-route__label">{label}</span>
    </div>
  );
  const link = (id: string) => (
    <span key={id} className="connection-route__link" aria-hidden="true">
      <span className="connection-route__flow">
        <span className="connection-route__lane connection-route__lane--up" data-band={flow.upBand} data-packet-count={upCount}>{routePackets(upCount)}</span>
        <span className="connection-route__lane connection-route__lane--down" data-band={flow.downBand} data-packet-count={downCount}>{routePackets(downCount)}</span>
      </span>
    </span>
  );
  return (
    <div
      ref={routeRef}
      className={`connection-route connection-route--${kind} connection-route--${state}${reconnecting ? " connection-route--reconnecting" : ""}`}
      role="group"
      aria-label="Connection route"
      title={activeRoute ? flow.description : undefined}
      data-flow-moving={activeRoute && flow.moving ? "true" : "false"}
      data-flow-scope={flow.scope}
      data-up-band={flow.upBand}
      data-down-band={flow.downBand}
      data-flow-paused={offscreen ? "true" : undefined}
    >
      <div className="connection-route__track">
        {node("device", "monitor", "This device", activeRoute)}
        {kind === "direct" ? (
          link("direct")
        ) : (
          <>
            {link("vpn")}
            {node("tunnel", "shield", "VPN tunnel", activeRoute)}
            {link("internet")}
          </>
        )}
        {node("internet", "globe", "Internet", activeRoute)}
      </div>
      <div className="connection-route__flow-meta" data-active={activeRoute ? "true" : "false"}>
        <span className="connection-route__legend">
          <span><i className="connection-route__swatch connection-route__swatch--up" aria-hidden="true" />Upload</span>
          <span><i className="connection-route__swatch connection-route__swatch--down" aria-hidden="true" />Download</span>
        </span>
        <span className="connection-route__flow-note">{flowNote}</span>
      </div>
      <p className="connection-route__caption">{caption}</p>
    </div>
  );
};

const startupMessage = (stage?: string | null): string => {
  switch (stage) {
    case "preparing": return "Preparing the selected profile";
    case "server": return "Resolving the VPN server address";
    case "switch_guard": return "Blocking direct internet during the profile switch";
    case "resolver": return "Starting the local DNS resolver";
    case "routes": return "Installing tunnel routes, firewall rules and DNS capture";
    case "readiness": return "Checking the VPN connection";
    case "dns_reply": return "Waiting for a DNS answer. The VPN server accepted TCP.";
    case "server_reply": return "Waiting for the VPN server to accept TCP. DNS answered.";
    case "probes": return "Running DNS, egress and packet transfer checks";
    case "invariants": return "Checking tunnel safeguards";
    case "proxy": return "Starting the local proxy";
    case "system_proxy": return "Applying system proxy settings";
    default: return "Waiting for the core to finish starting";
  }
};

const startupDnsMessages: Record<NonNullable<StatusResponse["startup_dns_warning"]>, string> = {
  no_usable_answer: "The startup DNS check did not get a usable answer. Websites may fail to open by name.",
  some_names_unresolved: "DNS answered the main check, but could not resolve one or more test names. Your provider may filter those names.",
  unexpected_address: "The startup DNS check found a local or reserved address for a public name. This may indicate filtering or a modified DNS response.",
};

const idleStatus: StatusResponse = {
  state: "idle",
  profile: null,
  since: null,
  bytes_up: 0,
  bytes_down: 0,
  resolver: null,
  last_exit_reason: null,
  last_profile: null,
  generation: 0,
};

export const ConnectionScreen = ({
  initialStatus,
  initialProfiles,
  initialGroups,
  initialAdvancedTestsOpen,
  initialProxy,
  initialCapabilities,
  initialMode,
  initialDismissedTips,
  initialCoreUpdate,
  requestedProfile,
  onOpenPermissions,
  onNavigate,
}: ConnectionScreenProps) => {
  const { t, formatBytes, formatDuration } = useI18n();
  const { isAdvanced } = useUiMode();
  const {
    layout,
    connectionDetailsOpen,
    setConnectionDetailsOpen,
    connectionDetailsPinned,
    setConnectionDetailsPinned,
  } = useDesktopLayout();
  const compact = layout === "compact";
  const platform = currentPlatform();
  const recoveryPlatform: RecoverySessionState["platform"] =
    platform === "windows" || platform === "macos" ? platform : "linux";
  const isMac = platform === "macos";
  const modeOptions = connectionModeOptionsForPlatform(platform);
  const initialIdle = initialStatus ?? idleStatus;
  const [status, setStatus] = useState<StatusResponse>(initialIdle);
  const [profiles, setProfiles] = useState<ProfileView[]>(initialProfiles ?? []);
  const [groups, setGroups] = useState<ProfileGroupView[]>(initialGroups ?? []);
  const [chosenGroup, setChosenGroup] = useState<string | null>(null);
  const [profileDialog, setProfileDialog] = useState<"import" | "export" | null>(null);
  const [profileToTest, setProfileToTest] = useState<string | null>(null);
  const [profileBusy, setProfileBusy] = useState(false);
  const [profileError, setProfileError] = useState("");
  const [shareLink, setShareLink] = useState("");
  const {
    profileCheck,
    lastAdvancedUrl,
    results: testResults,
    activeKind: activeTestKind,
    runningAll,
    error: testError,
    startTest,
    runAll,
    clearProfileCheck,
    clearResults: clearConnectionTestResults,
  } = useConnectionTests();
  const [advancedTestsOpen, setAdvancedTestsOpen] = useState(
    initialAdvancedTestsOpen ?? lastAdvancedUrl !== undefined,
  );
  const [proxy, setProxy] = useState<ProxyStatusResponse | null>(initialProxy ?? null);
  const [capabilities, setCapabilities] = useState<CapabilityView[]>(initialCapabilities ?? []);
  const [connectionMode, setConnectionMode] = useState<string>(() =>
    connectionModeForPlatform(initialMode ?? initialProxy?.mode ?? "tun", platform),
  );
  const [dismissedTips, setDismissedTips] = useState<string[]>(
    initialDismissedTips ?? readDismissedTips(),
  );
  const [modeBusy, setModeBusy] = useState(false);
  const optimizerMode = connectionMode === "optimizer";
  const [selectedProfile, setSelectedProfile] = useState<string>(() =>
    preferredConnectionProfile(initialIdle, initialProfiles ?? []),
  );
  const [loading, setLoading] = useState(!initialStatus);
  const actionId = useRef(0);
  const pending = useRef<ConnectionAction | null>(null);
  const [unreachable, setUnreachable] = useState(false);
  const [busyAction, setBusyAction] = useState<ConnectionAction | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  const [connectStarted, setConnectStarted] = useState<number | null>(null);
  const [clockSeconds, setClockSeconds] = useState(() => Math.floor(Date.now() / 1000));
  const [testUrl, setTestUrl] = useState(profileCheck?.url ?? DEFAULT_CONNECTION_TEST_URL);
  const [advancedTestUrl, setAdvancedTestUrl] = useState(lastAdvancedUrl ?? DEFAULT_CONNECTION_TEST_URL);
  const [maxConnections, setMaxConnections] = useState(384);
  const [nativeStatus, setNativeStatus] = useState<NativeExtensionStatus | null>(null);
  const [trafficRates, setTrafficRates] = useState<TrafficRates | null>(null);
  const [trafficSamples, setTrafficSamples] = useState<Array<{ up: number; down: number }>>([]);
  const trafficSamplerRef = useRef<TrafficSampler | null>(null);
  const trafficExpiryTimerRef = useRef<number | null>(null);
  const profileRequestRef = useRef<number | null>(null);
  const [recoverySession, setRecoverySession] = useState<RecoverySessionState | null>(null);
  const recoverySessionRef = useRef<RecoverySessionState | null>(null);
  const recoveryLogId = useRef(0);
  const recoveryAutoCloseRef = useRef<number | null>(null);
  const recoveryErrorSinceRef = useRef<number | null>(null);

  const refresh = async () => {
    const id = actionId.current;
    const [nextStatus, nextProxy] = await Promise.all([statusApi.status(), statusApi.proxy().catch(() => null)]);
    if (id !== actionId.current) return;
    setUnreachable(false);
    setStatus(nextStatus);
    setError((previous) => reconcileCleanupError(previous, nextStatus));
    setProxy(nextProxy);
  };

  const retry = () => {
    const id = actionId.current;
    setLoading(true);
    setError(null);
    Promise.all([
      statusApi.status(),
      profilesApi.list(),
      profilesApi.groups(),
      statusApi.proxy().catch(() => null),
      settingsApi.capabilities().catch(() => ({ capabilities: [] as CapabilityView[] })),
      settingsApi.get().catch(() => null),
    ])
      .then(([nextStatus, nextProfiles, nextGroups, nextProxy, capabilityResponse, settingsResponse]) => {
        if (id !== actionId.current) return;
        setUnreachable(false);
        setStatus(nextStatus);
        setProfiles(nextProfiles);
        setGroups(nextGroups.groups);
        setChosenGroup(null);
        setProxy(nextProxy);
        setCapabilities(capabilityResponse.capabilities);
        if (settingsResponse) {
          setConnectionMode(
            connectionModeForPlatform(settingsResponse.settings.connection.mode, platform),
          );
          setTestUrl(profileCheck?.url ?? settingsResponse.settings.testing.url);
          setAdvancedTestUrl(lastAdvancedUrl ?? settingsResponse.settings.testing.url);
          setMaxConnections(settingsResponse.settings.connection.max_connections ?? 384);
        }
        setSelectedProfile(preferredConnectionProfile(nextStatus, nextProfiles));
        setLoading(false);
      })
      .catch((failure) => {
        if (id !== actionId.current) return;
        setUnreachable(true);
        setError(describeFailure(failure));
        setLoading(false);
      });
  };

  useEffect(() => {
    if (initialStatus) return;
    const id = actionId.current;
    let alive = true;
    const current = () => alive && id === actionId.current;
    Promise.all([
      readOnReopen(statusApi.status, current),
      readOnReopen(profilesApi.list, current),
      readOnReopen(profilesApi.groups, current),
      statusApi.proxy().catch(() => null),
      readOnReopen(settingsApi.capabilities, current).catch(() => ({ capabilities: [] as CapabilityView[] })),
      readOnReopen(settingsApi.get, current).catch(() => null),
    ])
      .then(([nextStatus, nextProfiles, nextGroups, nextProxy, capabilityResponse, settingsResponse]) => {
        if (!alive || id !== actionId.current) return;
        setUnreachable(false);
        setStatus(nextStatus);
        setProfiles(nextProfiles);
        setGroups(nextGroups.groups);
        setChosenGroup(null);
        setProxy(nextProxy);
        setCapabilities(capabilityResponse.capabilities);
        if (settingsResponse) {
          setConnectionMode(
            connectionModeForPlatform(settingsResponse.settings.connection.mode, platform),
          );
          setTestUrl(profileCheck?.url ?? settingsResponse.settings.testing.url);
          setAdvancedTestUrl(lastAdvancedUrl ?? settingsResponse.settings.testing.url);
          setMaxConnections(settingsResponse.settings.connection.max_connections ?? 384);
        }
        setSelectedProfile(preferredConnectionProfile(nextStatus, nextProfiles));
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive || id !== actionId.current) return;
        setUnreachable(true);
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => { alive = false; };
  }, [initialStatus]);

  useEffect(() => {
    if (initialStatus || loading) return;
    let alive = true;
    const starting = status.state === "starting";
    let polling = false;
    const timer = setInterval(() => {
      if (!shouldPoll() || polling || pending.current) return;
      polling = true;
      const id = actionId.current;
      const current = () => alive && id === actionId.current;
      void Promise.all([
        statusApi.status().then((next) => {
          if (!current()) return;
          setUnreachable(false);
          setStatus((previous) => JSON.stringify(previous) === JSON.stringify(next) ? previous : next);
          setError((previous) => reconcileCleanupError(previous, next));
        }).catch(() => { if (current()) setUnreachable(true); }),
        !starting && statusApi.proxy().then((next) => {
          if (current()) setProxy((previous) => JSON.stringify(previous) === JSON.stringify(next) ? previous : next);
        }).catch(() => undefined),
      ]).finally(() => { polling = false; });
    }, starting ? 100 : 750);
    return () => { alive = false; clearInterval(timer); };
  }, [initialStatus, loading, status.state]);

  const phase = unreachable && !busyAction ? "error" : connectionPhase(status, busyAction);
  const active = phase === "active";
  const waitingToReconnect = !unreachable && phase === "error" && status.reconnect_pending === true;
  const headline = waitingToReconnect ? "Reconnecting automatically" : connectionHeadline(phase);

  useEffect(() => {
    if (phase !== "starting") setConnectStarted(null);
    if (!active && phase !== "starting") return;
    setClockSeconds(Math.floor(Date.now() / 1000));
    const timer = setInterval(() => setClockSeconds(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(timer);
  }, [active, phase]);

  useEffect(() => {
    if (!requestedProfile || profileRequestRef.current === requestedProfile.nonce || loading) return;
    const target = profiles.find((profile) => profile.name === requestedProfile.name && profile.valid);
    if (!target) {
      if (profiles.length > 0) profileRequestRef.current = requestedProfile.nonce;
      return;
    }
    if (busyAction !== null || status.state === "starting" || status.state === "stopping") {
      profileRequestRef.current = requestedProfile.nonce;
      return;
    }
    setChosenGroup(target.group);
    setSelectedProfile(target.name);
    profileRequestRef.current = requestedProfile.nonce;
  }, [requestedProfile, loading, profiles, busyAction, status.state]);

  useEffect(() => {
    const clearTrafficExpiry = () => {
      if (trafficExpiryTimerRef.current !== null) {
        window.clearTimeout(trafficExpiryTimerRef.current);
        trafficExpiryTimerRef.current = null;
      }
    };
    if (!active) {
      clearTrafficExpiry();
      trafficSamplerRef.current = null;
      setTrafficRates(null);
      setTrafficSamples([]);
      return clearTrafficExpiry;
    }
    const sample = sampleTrafficRates(
      trafficSamplerRef.current,
      readTrafficCounters(status),
      { since: status.since, generation: status.generation },
      Date.now(),
    );
    trafficSamplerRef.current = sample.sampler;
    setTrafficRates((previous) => trafficRatesEqual(previous, sample.rates) ? previous : sample.rates);
    setTrafficSamples((samples) => {
      const next = sample.rates.total;
      if (sample.reset) return [{ up: next.up, down: next.down }];
      const last = samples[samples.length - 1];
      if (last && last.up === next.up && last.down === next.down) return samples;
      return [...samples, { up: next.up, down: next.down }].slice(-60);
    });
    clearTrafficExpiry();
    if (
      sample.rates.total.up > 0 || sample.rates.total.down > 0
      || (sample.rates.proxy !== null && (sample.rates.proxy.up > 0 || sample.rates.proxy.down > 0))
      || (sample.rates.direct !== null && (sample.rates.direct.up > 0 || sample.rates.direct.down > 0))
    ) {
      trafficExpiryTimerRef.current = window.setTimeout(() => {
        trafficExpiryTimerRef.current = null;
        trafficSamplerRef.current = null;
        setTrafficRates((previous) => previous ? expireTrafficRates(previous) : previous);
        setTrafficSamples((samples) => [...samples, { up: 0, down: 0 }].slice(-60));
      }, TRAFFIC_RATE_STALE_MS);
    }
    return clearTrafficExpiry;
  }, [
    active,
    connectionMode,
    status.bytes_up,
    status.bytes_down,
    status.since,
    status.generation,
    status.session_bytes_by_decision,
  ]);

  useEffect(() => {
    if (!isMac) return;
    let alive = true;
    const loadNativeStatus = () => {
      nativeExtensionStatus()
        .then((next) => {
          if (alive) setNativeStatus(next);
        })
        .catch(() => {
          if (alive) setNativeStatus(null);
        });
    };
    loadNativeStatus();
    const timer = window.setInterval(loadNativeStatus, 3000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [isMac]);

  const startQuickTest = (kind: string) => {
    startTest(kind, advancedTestUrl);
  };

  const clearRecoveryAutoClose = () => {
    if (recoveryAutoCloseRef.current !== null) {
      window.clearTimeout(recoveryAutoCloseRef.current);
      recoveryAutoCloseRef.current = null;
    }
  };

  const updateRecovery = (update: (previous: RecoverySessionState) => RecoverySessionState) => {
    const previous = recoverySessionRef.current;
    if (!previous) return;
    const next = update(previous);
    recoverySessionRef.current = next;
    setRecoverySession(next);
  };

  const patchRecovery = (patch: Partial<RecoverySessionState>) => {
    updateRecovery((previous) => ({ ...previous, ...patch }));
  };

  const appendRecoveryLog = (message: string, tone: RecoveryLogTone = "info") => {
    updateRecovery((previous) => ({
      ...previous,
      logs: [
        ...previous.logs,
        { id: ++recoveryLogId.current, at: Date.now(), tone, message },
      ],
    }));
  };

  const closeRecoverySession = (notice?: string) => {
    clearRecoveryAutoClose();
    setRecoverySessionActive(false);
    const current = recoverySessionRef.current;
    if (current) {
      const next = { ...current, open: false, busy: false };
      recoverySessionRef.current = next;
      setRecoverySession(next);
    }
    if (notice) notify(notice);
  };

  const scheduleRecoveryClose = (notice: string, delay = 1000) => {
    clearRecoveryAutoClose();
    recoveryAutoCloseRef.current = window.setTimeout(() => {
      recoveryAutoCloseRef.current = null;
      closeRecoverySession(notice);
    }, delay);
  };

  const finishRecoverySuccess = (profileLabel?: string | null) => {
    const current = recoverySessionRef.current;
    if (!current?.open || ["complete", "cancelled", "failed"].includes(current.stage)) return;
    const label = profileLabel || current.report?.profile || null;
    appendRecoveryLog(label ? `Connection active: ${label}.` : "Connection active.", "success");
    patchRecovery({
      stage: "complete",
      statusText: "Recovery complete",
      detail: label
        ? `${label} is connected. Recovery logs are recorded in Logs & events.`
        : "The connection is active. Recovery logs are recorded in Logs & events.",
      finding: null,
      busy: false,
      error: "",
    });
    scheduleRecoveryClose(
      label
        ? `Recovered and connected to ${label}. Recovery logs are saved in Logs & Events.`
        : "Recovered and connected. Recovery logs are saved in Logs & Events.",
    );
  };

  const failRecoverySession = (statusText: string, detail: string, errorMessage?: string) => {
    const current = recoverySessionRef.current;
    if (!current?.open || ["complete", "cancelled", "failed"].includes(current.stage)) return;
    const message = errorMessage || detail;
    appendRecoveryLog(`${statusText}: ${message}`, "error");
    clearRecoveryAutoClose();
    patchRecovery({
      stage: "failed",
      statusText,
      detail,
      error: message,
      finding: null,
      busy: false,
    });
  };

  const beginRecoverySession = () => {
    clearRecoveryAutoClose();
    const initial: RecoverySessionState = {
      open: true,
      stage: "starting",
      statusText: "Starting emergency recovery",
      detail: "Ordonnanz is preparing to stop the current session and clean up helper state.",
      logs: [{
        id: ++recoveryLogId.current,
        at: Date.now(),
        tone: "info",
        message: "Emergency recovery requested.",
      }],
      report: null,
      finding: null,
      platform: recoveryPlatform,
      busy: false,
      error: "",
    };
    recoveryErrorSinceRef.current = null;
    recoverySessionRef.current = initial;
    setRecoverySession(initial);
    setRecoverySessionActive(true);
  };

  const cancelRecoveryConfirmation = () => {
    const current = recoverySessionRef.current;
    if (!current) return;
    const token = current.finding?.confirmation_token;
    if (token) {
      window.dispatchEvent(new CustomEvent(RECOVERY_DISMISS_EVENT, { detail: { token } }));
    }
    appendRecoveryLog("Recovery cancelled before applying the confirmed repair.", "warn");
    patchRecovery({
      stage: "cancelled",
      statusText: "Recovery cancelled",
      detail: "No repair was applied. Recovery logs are recorded in Logs & events.",
      finding: null,
      busy: false,
      error: "",
    });
    scheduleRecoveryClose("Recovery cancelled. Recovery logs are saved in Logs & Events.");
  };

  const confirmRecoveryFinding = async () => {
    const current = recoverySessionRef.current;
    const finding = current?.finding;
    const token = finding?.confirmation_token;
    if (!current?.open || !finding || !token || current.busy) return;
    const description = describeRecoveryFinding(finding, current.platform);
    appendRecoveryLog(
      `Applying confirmed action: ${description.confirmLabel} — ${description.ownerName}`,
      "info",
    );
    patchRecovery({
      busy: true,
      stage: "repairing",
      statusText: "Applying your confirmed repair",
      detail: description.willHappen,
      error: "",
    });
    try {
      const result = await recoveryApi.confirm(token, finding.scenario);
      const failedAction = [...(result.actions ?? [])]
        .reverse()
        .find((action) => action.status === "failed");
      appendRecoveryLog(
        `Recovery report: ${result.outcome} — ${result.summary}`,
        result.outcome === "failed" ? "error" : "success",
      );
      if (result.outcome === "failed") {
        const message = `Ordonnanz could not finish stopping ${description.ownerName}. ${
          failedAction?.detail ?? result.summary
        }`;
        patchRecovery({
          stage: "failed",
          statusText: "The confirmed repair failed",
          detail: result.summary,
          report: result,
          finding: null,
          busy: false,
          error: message,
        });
        appendRecoveryLog(message, "error");
        return;
      }
      recoveryErrorSinceRef.current = null;
      patchRecovery({
        report: result,
        finding: null,
        busy: false,
        stage: "verifying",
        statusText: "Checking the connection",
        detail: "The repair was applied. Ordonnanz is retrying the connection and waiting for its safeguards to pass.",
        error: "",
      });
      appendRecoveryLog("Confirmed repair applied. Waiting for the connection to become active.", "info");
    } catch (failure) {
      const message = failure instanceof Error
        ? failure.message
        : "Check the helper service and try again.";
      appendRecoveryLog(`Confirmed repair request failed: ${message}`, "error");
      patchRecovery({
        busy: false,
        stage: "confirming",
        statusText: "Your confirmation is still needed",
        detail: "The confirmed repair request did not complete. Check the helper service and try again.",
        error: `Ordonnanz could not stop ${description.ownerName}. ${message}`,
      });
    }
  };

  const startEmergencyRecovery = () => {
    if (pending.current || busyAction !== null) return;
    beginRecoverySession();
    void act("recover");
  };

  const act = async (kind: ConnectionAction, profile?: string, force = false) => {
    if (pending.current === "recover" || (pending.current && kind === "up")
      || (pending.current === "down" && kind === "down")) return;
    const id = ++actionId.current;
    pending.current = kind;
    if (kind === "up") setConnectStarted(Math.floor(Date.now() / 1000));
    if (kind === "recover") setLoading(false);
    setBusyAction(kind);
    setError(null);
    if (kind === "recover") {
      appendRecoveryLog("Stopping the current session and clearing saved reconnect state.", "info");
      patchRecovery({
        stage: "stopping",
        statusText: "Stopping the session",
        detail: "Ordonnanz is tearing down the current session and reconciling helper state before reconnecting.",
      });
    } else if (kind === "up" && recoverySessionRef.current?.open) {
      recoveryErrorSinceRef.current = null;
      appendRecoveryLog(
        profile ? `Starting connection attempt for ${profile}.` : "Starting Optimizer connection attempt.",
        "info",
      );
      patchRecovery({
        stage: "reconnecting",
        statusText: profile ? `Reconnecting ${profile}` : "Reconnecting Optimizer",
        detail: "Starting the connection and checking its safeguards. If it fails, Auto Recovery diagnoses the problem and retries.",
        error: "",
      });
    }
    try {
      const response = await (kind === "recover" ? statusApi.recover()
        : kind === "up" ? statusApi.up(profile) : statusApi.down(force));
      if (id !== actionId.current) return;
      setStatus(response);
      setUnreachable(false);
      if (kind !== "up" && response.state === "idle") {
        if (kind === "recover") {
          appendRecoveryLog("Session stopped and helper state reconciled.", "success");
          const plan = planRecoveryReconnect(status, selectedProfile, optimizerMode);
          if (plan.reconnect) {
            pending.current = null;
            setBusyAction(null);
            void act("up", plan.profile);
          } else {
            failRecoverySession(
              "Choose a profile to reconnect",
              "Emergency recovery stopped the session, but no profile is selected for reconnection. Choose a profile, then connect again.",
              "No profile is selected for reconnection.",
            );
            retry();
          }
        } else {
          notify("Disconnected.");
        }
      } else if (kind === "up" && response.state === "active") {
        if (recoverySessionRef.current?.open) {
          finishRecoverySuccess(profile ?? response.profile);
        } else {
          notify(profile ? `Profile ${profile} is active.` : "Optimizer session is active.");
        }
      }
    } catch (failure) {
      if (id !== actionId.current) return;
      const described = describeFailure(failure);
      setError(described);
      if (recoverySessionRef.current?.open) {
        if (kind === "recover") {
          failRecoverySession(
            "Emergency recovery could not start",
            "The core did not complete the recovery request. Check the helper service and try again.",
            described,
          );
        } else if (kind === "up") {
          failRecoverySession(
            "Recovery could not reconnect",
            "The connection attempt did not start. Check the network, profile and helper service, then try again.",
            described,
          );
        }
      }
      await refresh().catch(() => {
        if (id === actionId.current) setUnreachable(true);
      });
    } finally {
      if (id === actionId.current) {
        pending.current = null;
        setBusyAction(null);
      }
    }
  };

  useEffect(() => () => {
    if (recoveryAutoCloseRef.current !== null) {
      window.clearTimeout(recoveryAutoCloseRef.current);
      recoveryAutoCloseRef.current = null;
    }
    setRecoverySessionActive(false);
  }, []);

  useEffect(() => {
    const session = recoverySession;
    if (!session?.open || !["reconnecting", "verifying"].includes(session.stage)) return;
    let alive = true;
    let checking = false;
    const check = async () => {
      if (!alive || checking) return;
      const current = recoverySessionRef.current;
      if (!current?.open || !["reconnecting", "verifying"].includes(current.stage)) return;
      if (status.state === "active") {
        appendRecoveryLog("Connection active; tunnel and safeguards passed.", "success");
        finishRecoverySuccess(status.profile ?? selectedProfile ?? undefined);
        return;
      }
      if (status.state !== "error") {
        recoveryErrorSinceRef.current = null;
        return;
      }
      const pendingCount = status.recovery?.pending_confirmations ?? 0;
      if (pendingCount > 0) {
        checking = true;
        try {
          const response = await recoveryApi.status();
          if (!alive) return;
          const report = response.report ?? null;
          const pending = report?.pending_confirmations?.find((finding) => finding.confirmation_token);
          if (pending) {
            const prior = recoverySessionRef.current;
            if (prior?.finding?.confirmation_token === pending.confirmation_token) return;
            const reportPlatform = report?.platform ?? recoveryPlatform;
            const description = describeRecoveryFinding(pending, reportPlatform);
            patchRecovery({
              stage: "confirming",
              statusText: "Your confirmation is needed",
              detail: description.summary,
              finding: pending,
              report,
              platform: reportPlatform,
              busy: false,
              error: "",
            });
            appendRecoveryLog(
              `Confirmation requested: ${description.kindLabel}: ${description.ownerName}. ${description.summary}`,
              "warn",
            );
            return;
          }
          if (report && status.state === "error"
            && ["failed", "guide_only", "skipped"].includes(report.outcome)) {
            failRecoverySession(
              "Recovery needs attention",
              report.summary,
              report.summary,
            );
            return;
          }
          patchRecovery({ report });
        } catch {
          // The next poll retries while the confirmation report is being written.
        } finally {
          checking = false;
        }
        return;
      }
      const outcome = status.recovery?.outcome;
      if (outcome && ["failed", "guide_only", "skipped"].includes(outcome)) {
        failRecoverySession(
          "Recovery needs attention",
          status.recovery?.summary ?? "Auto Recovery could not finish automatically. Review Diagnostics and Logs & events, then try again.",
          status.recovery?.summary ?? status.last_exit_reason ?? undefined,
        );
        return;
      }
      if (outcome !== "retrying" && outcome !== "needs_confirmation") {
        if (recoveryErrorSinceRef.current === null) {
          recoveryErrorSinceRef.current = Date.now();
        }
        if (Date.now() - recoveryErrorSinceRef.current >= 2500) {
          failRecoverySession(
            "Recovery could not reconnect",
            "The connection is still failing. Review Diagnostics and Logs & events for the latest details, then try again.",
            status.last_exit_reason ?? undefined,
          );
        }
      }
    };
    void check();
    const timer = window.setInterval(() => {
      if (alive && shouldPoll()) void check();
    }, 500);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
    // Recovery helpers read stable refs/setters; this effect follows session and core state changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    recoverySession?.open,
    recoverySession?.stage,
    status.state,
    status.recovery?.report_id,
    status.recovery?.outcome,
    status.recovery?.pending_confirmations,
    status.recovery?.summary,
    status.profile,
    status.last_exit_reason,
    selectedProfile,
    recoveryPlatform,
  ]);

  const disconnect = (force: boolean) => {
    setConfirmDisconnect(false);
    void act("down", undefined, force);
  };

  const changeMode = (value: string) => {
    if (unreachable || modeBusy || busyAction !== null || status.state === "active" || status.state === "starting" || status.state === "stopping") {
      return;
    }
    setModeBusy(true);
    setError(null);
    settingsApi
      .get()
      .then((response) =>
        settingsApi.update({
          ...response.settings,
          connection: { ...response.settings.connection, mode: value },
        }),
      )
      .then((response) => {
        setConnectionMode(
          connectionModeForPlatform(response.settings.connection.mode, platform),
        );
        setCapabilities(response.capabilities);
        notify(`Connection mode saved: ${connectionModeOption(response.settings.connection.mode).label}.`);
      })
      .catch((failure) => setError(describeFailure(failure)))
      .finally(() => setModeBusy(false));
  };

  const hideModeTip = (tip: TipDefinition) => {
    setDismissedTips((previous) => dismissTip(previous, tip.id));
  };

  const refreshStatus = () => {
    if (pending.current) return;
    void Promise.all([refresh(), profilesApi.list(), profilesApi.groups()])
      .then(([, nextProfiles, nextGroups]) => {
        setProfiles(nextProfiles);
        setGroups(nextGroups.groups);
        if (typeof window !== "undefined") window.dispatchEvent(new Event(PROFILES_CHANGED_EVENT));
        notify("Connection status refreshed.");
      })
      .catch((failure) => setError(describeFailure(failure)));
  };

  if (loading) {
    return <Panel title={t("connection.title")}><p role="status">Loading connection status…</p></Panel>;
  }

  const starting = phase === "starting";
  const stopping = phase === "stopping";
  const groupOptions = new Map(groups.map((group) => [group.name, group]));
  if (!groupOptions.has("local")) {
    groupOptions.set("local", { name: "local", count: 0, active: false });
  }
  for (const profile of profiles) {
    if (!groupOptions.has(profile.group)) {
      groupOptions.set(profile.group, { name: profile.group, count: 0, active: false });
    }
  }
  const lockedProfile = (starting || stopping)
    ? (busyAction === "up" ? selectedProfile : status.profile) ?? selectedProfile
    : null;
  const preferredGroup = profiles.find((profile) => profile.name === (lockedProfile ?? selectedProfile))?.group;
  const selectedGroup = lockedProfile && preferredGroup ? preferredGroup
    : chosenGroup && groupOptions.has(chosenGroup) ? chosenGroup : preferredGroup ?? "local";
  const subscriptionManaged = groupOptions.get(selectedGroup)?.subscription_managed === true;
  const groupProfiles = profiles.filter((profile) => profile.group === selectedGroup);
  const validProfiles = groupProfiles.filter((profile) => profile.valid);
  const invalidProfiles = groupProfiles.filter((profile) => !profile.valid);
  const displayedSelection = validProfiles.find((profile) => profile.name === (lockedProfile ?? selectedProfile));
  const testProfile = active ? status.profile : displayedSelection?.name ?? null;
  const groupLocked = starting || stopping || busyAction !== null;
  const canSwitch = !optimizerMode && (active || waitingToReconnect) && Boolean(
    displayedSelection && displayedSelection.name !== status.profile,
  );
  const previousProfileCheck = profileCheck && (
    profileCheck.profile !== testProfile || profileCheck.active !== active || profileCheck.url !== testUrl.trim()
  );
  const testingProfile = activeTestKind === "profile_url";
  const webUrl = isWebTestUrl(testUrl);
  const proxyMode = proxy?.mode === "system-proxy" || proxy?.mode === "tun+system-proxy";
  const tunCapability = capabilities.find((capability) => capability.key === "connection.tun");
  const systemProxyCapability = capabilities.find((capability) => capability.key === "connection.system_proxy");
  const selectedMode = connectionModeOption(connectionMode);
  const selectedModeIssue = connectionModeCapabilityIssue(connectionMode, capabilities);
  const tunHelperAvailable = capabilities.some(
    (capability) => capability.key === "connection.tun" && capability.supported,
  );
  const nativeSetupReady = nativeMacSetupReady(isMac, nativeStatus);
  const nativeSetupIssue = nativeMacSetupIssue(isMac, nativeStatus);
  const showNativeSetupTip =
    isMac &&
    connectionMode === "native" &&
    nativeStatus !== null &&
    !nativeSetupReady &&
    nativeSetupIssue !== null;
  const nativeModeBlocked = isMac && connectionMode === "native" &&
    (!nativeSetupReady || selectedModeIssue !== null);
  const currentModeTip = tipForMode(connectionMode, platform);
  const showModeTip = Boolean(
    currentModeTip &&
    !dismissedTips.includes(currentModeTip.id) &&
    !showNativeSetupTip,
  );
  const modeLocked = unreachable || active || waitingToReconnect || status.profile_switch_guard === true
    || busyAction !== null || starting || stopping || modeBusy;
  const osProxyMode = proxyMode || selectedMode.usesOsProxy;
  const switchGuardHeld = !unreachable && status.profile_switch_guard === true && !active && !starting && !stopping;
  const startupText = busyAction === "up"
    ? optimizerMode
      ? "Preparing Optimizer only and checking the TUN helper permissions"
      : isMac && selectedMode.usesTun && connectionMode !== "native"
        ? "Preparing the profile and checking tunnel helper permissions"
        : "Preparing the selected profile and requesting a connection"
    : startupMessage(status.startup_stage);
  const startedAt = connectStarted ?? status.since ?? clockSeconds;
  const startupStuck = starting && connectStarted !== null && clockSeconds - connectStarted >= 20;
  const recoveryWarranted = phase === "error" || waitingToReconnect || switchGuardHeld || unreachable
    || busyAction === "recover" || startupStuck
    || Boolean(status.recovery && ["needs_confirmation", "guide_only", "failed"].includes(status.recovery.outcome));
  const badgeStatus = waitingToReconnect ? "Reconnecting"
    : active ? "Connected"
      : phase === "idle" ? "Disconnected"
        : starting ? "Connecting"
          : stopping ? "Disconnecting" : "Error";
  const badgeTone: "success" | "danger" | "warning" | "neutral" = active
    ? "success" : phase === "error" ? "danger" : starting || stopping ? "warning" : "neutral";
  const identityProfile = optimizerMode ? null
    : active || waitingToReconnect ? status.profile ?? selectedProfile
      : starting ? lockedProfile ?? selectedProfile
        : selectedProfile;
  const identityGroup = identityProfile
    ? profiles.find((profile) => profile.name === identityProfile)?.group ?? selectedGroup
    : selectedGroup;
  const identityTitle = optimizerMode ? "Optimizer only" : identityProfile || "No profile selected";
  const identityDetail = optimizerMode
    ? "No VPN profile or server is used in this mode."
    : identityProfile
      ? `${active ? "Active profile" : starting ? "Connecting profile" : "Selected profile"} · ${identityGroup} group`
      : "Choose a validated profile to connect.";
  const routeKind = connectionRouteKind(connectionMode);
  const latencyMs = testResults.url?.result?.latency_ms;
  const latencyText = typeof latencyMs === "number" ? `${latencyMs} ms` : null;
  const formatRate = (bytes: number | null | undefined) => bytes == null ? "—" : `${formatBytes(bytes)}/s`;
  const liveUpRate = active ? trafficRates?.total.up ?? 0 : 0;
  const liveDownRate = active ? trafficRates?.total.down ?? 0 : 0;
  const liveDuration = active && status.since ? formatDuration(Math.max(0, clockSeconds - status.since)) : "—";
  const maxTrafficSample = Math.max(1, ...trafficSamples.map((sample) => Math.max(sample.up, sample.down)));
  const trafficPoints = (key: "up" | "down") => trafficSamples.map((sample, index) => {
    const x = trafficSamples.length === 1 ? 100 : (index / (trafficSamples.length - 1)) * 100;
    const y = 100 - (sample[key] / maxTrafficSample) * 100;
    return `${x.toFixed(2)},${y.toFixed(2)}`;
  }).join(" ");
  const profileTestDisabled = !testProfile || !webUrl || unreachable || starting || stopping
    || modeBusy || runningAll || activeTestKind !== null;
  const runProfileTest = () => {
    if (profileTestDisabled || !testProfile) return;
    if (active) setProfileToTest(testProfile);
    else startTest("url", testUrl, { profile: testProfile, active });
  };

  const closeProfileDialog = () => {
    if (profileBusy) return;
    setProfileDialog(null);
    setProfileError("");
    setShareLink("");
  };

  const refreshProfiles = async () => {
    const [nextProfiles, nextGroups] = await Promise.all([profilesApi.list(), profilesApi.groups()]);
    setProfiles(nextProfiles);
    setGroups(nextGroups.groups);
    if (typeof window !== "undefined") window.dispatchEvent(new Event(PROFILES_CHANGED_EVENT));
    return nextProfiles;
  };

  const importedProfile = (name?: string) => {
    notify("Profile imported.");
    void refreshProfiles().then((nextProfiles) => {
      if (!groupLocked && name && nextProfiles.some((profile) => profile.name === name && profile.valid)) {
        setSelectedProfile(name);
      }
    }).catch((failure) => setError(describeFailure(failure)));
  };

  const addedSubscription = async (group: string) => {
    const nextProfiles = await refreshProfiles();
    if (!groupLocked) {
      setChosenGroup(group);
      setSelectedProfile(nextProfiles.find((profile) => profile.group === group && profile.valid)?.name ?? "");
    }
  };

  const exportProfile = async () => {
    if (profileBusy || subscriptionManaged || !displayedSelection) return;
    setProfileError("");
    setShareLink("");
    setProfileDialog("export");
    setProfileBusy(true);
    try {
      const result = await profilesApi.export(displayedSelection.name, "link");
      setShareLink(result.content);
    } catch (failure) {
      setProfileError(describeFailure(failure));
    } finally {
      setProfileBusy(false);
    }
  };

  const connectionPanel = (
      <Panel
        className="connection-hero-panel"
        shortcut="connection.status"
      >
        <div className="connection-hero">
          <div className="connection-hero__summary">
            <div className="connection-hero__identity">
              <StatusBadge status={badgeStatus} tone={badgeTone} />
              <p className="connection-identity__name">
                <TruncatedText text={identityTitle} maxChars={56} dir="ltr" />
              </p>
            </div>
            <p className="connection-identity__meta">{identityDetail}</p>
            <p className="connection-phase" aria-hidden={phase === "active" ? true : undefined}>
              {phase === "active" ? "" : starting ? (
                <>
                  {startupText}{" "}
                  <span className="ui-field__hint">
                    Elapsed <span dir="ltr">{formatDuration(Math.max(0, clockSeconds - startedAt))}</span>
                  </span>
                </>
              ) : headline}
            </p>
            {optimizerMode && (starting || active) && (
              <p className="ui-field__hint">
                {active
                  ? "Optimizer only is active: every flow routes directly with DNS optimization and packet priority; no VPN outbound is used."
                  : "Starting Optimizer only without dialing a VPN profile or server."}
              </p>
            )}
            {status.last_exit_reason && phase === "error" && (
              <p className="connection-error" role="alert">
                {status.last_exit_reason}
              </p>
            )}
            {status.last_exit_reason && phase === "idle" && (
              <p className="ui-field__hint">Last teardown: {status.last_exit_reason}</p>
            )}
            {switchGuardHeld && (
              <p className="ui-field__hint" role="status">
                Profile switch protection is held. Retry the connection or disconnect to release it.
              </p>
            )}
            {active && status.startup_dns_warning && (
              <div className="connection-tip connection-tip--warning" role="status">
                <div className="connection-tip__body">
                  <strong>DNS warning</strong>
                  <p>{startupDnsMessages[status.startup_dns_warning]}</p>
                  <p>Review your resolver under Routing Core → DNS, or run the DNS test in Network Testing.</p>
                </div>
              </div>
            )}
          </div>
          <div className="connection-hero__actions">
            <Button size="sm" icon={<Icon name="refresh" size={15} />} shortcut="connection.refresh" disabled={busyAction !== null || profileBusy} onClick={refreshStatus}>{t("common.refresh")}</Button>
            {switchGuardHeld && !waitingToReconnect && (
              <Button variant="danger" onClick={() => disconnect(false)}>
                {t("common.disconnect")}
              </Button>
            )}
            {canSwitch && displayedSelection && (
              <Button variant="primary" shortcut="connection.switch-profile"
                disabled={unreachable || groupLocked || nativeModeBlocked}
                onClick={() => void act("up", displayedSelection.name)}>
                Switch profile
              </Button>
            )}
            {starting ? (
              <Button variant="danger" shortcut="connection.power" onClick={() => disconnect(true)}>
                Cancel connection
              </Button>
            ) : waitingToReconnect ? (
              <Button variant="danger" shortcut="connection.power" onClick={() => disconnect(false)}>
                {t("common.disconnect")}
              </Button>
            ) : active ? (
              <Button
                variant="danger"
                shortcut="connection.power"
                loading={busyAction === "down" || stopping}
                onClick={() => {
                  if (osProxyMode) setConfirmDisconnect(true);
                  else disconnect(false);
                }}
              >
                {t("common.disconnect")}
              </Button>
            ) : (
              <Button
                variant="primary"
                shortcut="connection.power"
                loading={stopping}
                disabled={
                  (!displayedSelection && !optimizerMode) ||
                  busyAction !== null ||
                  unreachable ||
                  stopping ||
                  nativeModeBlocked
                }
                onClick={() => {
                  if (optimizerMode) void act("up");
                  else if (displayedSelection) void act("up", displayedSelection.name);
                }}
              >
                {stopping ? "Stopping…" : t("common.connect")}
              </Button>
            )}
          </div>
        </div>
        <ConnectionRoute kind={routeKind} phase={phase} waitingToReconnect={waitingToReconnect} unreachable={unreachable} rates={active ? trafficRates : null} activeConnections={status.active_connections} />
        <details
          className="connection-disclosure connection-profile-disclosure"
          open={!compact || validProfiles.length === 0 ? true : undefined}
        >
          <summary className="connection-disclosure__summary">
            <span>Profile and group</span>
            <strong>{optimizerMode ? "Not used in Optimizer only" : displayedSelection?.name ?? "Choose a profile"}</strong>
          </summary>
        <div className="connection-profile-controls ui-action-surface">
          <div className="connection-groups">
            <SelectField
              label="Groups"
              shortcut="connection.group"
              value={selectedGroup}
              essentialHint={subscriptionManaged}
              disabled={groupLocked || profileBusy || unreachable}
              onChange={(event) => {
                setChosenGroup(event.target.value);
                setSelectedProfile("");
              }}
              hint={subscriptionManaged ? "Refresh this group from its subscription link in Profiles."
                : layout === "detailed" ? "Choose a group to see its profiles." : undefined}
            >
              {[...groupOptions.values()].map((group) => (
                <option key={group.name} value={group.name}>
                  {group.name} · {group.subscription_managed ? "Subscription" : "Local"}
                </option>
              ))}
            </SelectField>
            <SelectField
              label={active || waitingToReconnect ? "Profile to use" : t("connection.profile")}
              shortcut="connection.profile"
              value={displayedSelection?.name ?? ""}
              disabled={groupLocked || validProfiles.length === 0 || profileBusy || unreachable}
              onChange={(event) => setSelectedProfile(event.target.value)}
              essentialHint={optimizerMode || groupLocked || active || waitingToReconnect}
              hint={optimizerMode
                ? "Optimizer only routes directly and needs no VPN profile or server."
                : groupLocked ? "A connection change is in progress." : active || waitingToReconnect
                ? "Choose another profile, then select Switch profile."
                : status.last_profile && status.last_profile === displayedSelection?.name
                  ? `Last connected profile remembered: ${status.last_profile}.`
                  : layout === "detailed" ? "Choose a validated profile from this group." : undefined}
            >
              <option value="">Select a profile…</option>
              {validProfiles.map((profile) => (
                <option key={profile.name} value={profile.name}>{profile.name} ({profile.outbound ?? "outbound"})</option>
              ))}
            </SelectField>
          </div>
          {!subscriptionManaged && !compact && (
            <div className="connection-profile-actions ui-action-footer ui-actions-end" role="group" aria-label="Profile transfer">
              <Button shortcut="connection.import" icon={<Icon name="plus" size={15} />} disabled={unreachable || profileBusy} onClick={() => setProfileDialog("import")}>Import profile</Button>
              <Button shortcut="connection.export" disabled={unreachable || profileBusy || !displayedSelection} onClick={() => void exportProfile()}>Export profile</Button>
            </div>
          )}
        </div>
        </details>
        {validProfiles.length === 0 && (
          <EmptyState
            title="No valid profiles"
            description={optimizerMode
              ? "Optimizer only needs no VPN profile. Import one only if you also want a VPN connection."
              : subscriptionManaged ? "Refresh this group from its subscription link in Profiles." : "Import a share link or configuration into this group to connect."}
          />
        )}
        {status.recovery &&
          ["needs_confirmation", "guide_only", "failed"].includes(status.recovery.outcome) && (
            <div className="connection-recovery" role="status">
              <p className="ui-field__hint">{status.recovery.summary}</p>
              {status.recovery.pending_confirmations > 0 && (
                <>
                  <p className="ui-field__hint">
                    {status.recovery.pending_confirmations} recovery finding
                    {status.recovery.pending_confirmations === 1 ? "" : "s"} waiting for your confirmation.
                  </p>
                  <Button
                    size="sm"
                    onClick={() => window.dispatchEvent(new Event(RECOVERY_REVIEW_EVENT))}
                  >
                    Review and confirm
                  </Button>
                </>
              )}
            </div>
          )}
      </Panel>
  );

  const connectionModePanel = (
      <Panel
        className="connection-mode-panel"
        title={compact ? undefined : "Connection mode"}
        tone="raised"
        description={layout === "detailed"
          ? "Choose how device traffic is captured. Mode changes are available while disconnected."
          : undefined}
      >
        <details
          className="connection-disclosure connection-mode-disclosure"
          open={!compact || recoveryWarranted || Boolean(selectedModeIssue) || showNativeSetupTip ? true : undefined}
        >
          <summary className="connection-disclosure__summary">
            <span>Connection mode</span>
            <strong>{selectedMode.label}</strong>
          </summary>
        <div className="connection-mode">
          <SelectField
            label="Mode"
            essentialHint={active || Boolean(selectedModeIssue) || connectionMode === "optimizer" || connectionMode === "native"}
            shortcut="connection.mode"
            value={connectionMode}
            disabled={modeLocked}
            onChange={(event) => changeMode(event.target.value)}
            hint={
              active
                ? "Disconnect before changing connection mode."
                : selectedModeIssue ?? (layout === "detailed" || connectionMode === "optimizer" || connectionMode === "native"
                  ? selectedMode.description : undefined)
            }
          >
            {modeOptions.map((option) => {
              const issue = connectionModeCapabilityIssue(option.id, capabilities);
              const needsNativeSetup = option.id === "native" && !nativeSetupReady;
              return (
                <option
                  key={option.id}
                  value={option.id}
                  disabled={Boolean(issue) || needsNativeSetup}
                >
                  {option.label}
                </option>
              );
            })}
          </SelectField>
          {selectedModeIssue && (
            <p className="ui-field__error" role="alert">
              {selectedModeIssue}
            </p>
          )}
          {showNativeSetupTip && nativeSetupIssue && (
            <div className="connection-tip connection-tip--warning" role="note">
              <div className="connection-tip__body">
                <strong>Native macOS VPN profile (TUN) needs setup first</strong>
                <p className="ui-field__hint connection-tip__text">
                  {nativeSetupIssue}
                </p>
                {tunHelperAvailable && (
                  <p className="ui-field__hint connection-tip__text">
                    To use full-device TUN without Apple signing, switch to TUN only or
                    TUN + system proxy; the first connect asks for administrator
                    authorization once for the privileged utun helper.
                  </p>
                )}
              </div>
              {(onOpenPermissions || onNavigate) && (
                <Button
                  size="sm"
                  shortcut="connection.native-permissions"
                  onClick={() => {
                    if (onOpenPermissions) onOpenPermissions();
                    else onNavigate?.("onboarding");
                  }}
                >
                  Open Permissions
                </Button>
              )}
              {nativeStatus?.state === "needs_approval" && (
                <Button
                  size="sm"
                  shortcut="connection.native-system"
                  onClick={() => {
                    void nativeOpenSystemSettings().catch(() => undefined);
                  }}
                >
                  Open System Settings
                </Button>
              )}
            </div>
          )}
          {showModeTip && currentModeTip && (
            <div className={`connection-tip connection-tip--${currentModeTip.tone}`} role="note">
              <div className="connection-tip__body">
                <strong>{currentModeTip.title}</strong>
                <p className="ui-field__hint connection-tip__text">
                  {layout === "compact" ? currentModeTip.compactBody : currentModeTip.body}
                </p>
              </div>
              <Button size="sm" shortcut="connection.hide-tip" onClick={() => hideModeTip(currentModeTip)}>
                Don't show this tip again
              </Button>
            </div>
          )}
          <div className="connection-recovery">
            <p className="ui-field__hint">
              {layout === "compact" ? "Use recovery if the session gets stuck; it cleans up and reconnects."
                : "If connecting or disconnecting gets stuck, recovery stops the session, restarts the core if needed and reconnects the same profile."}
            </p>
            <Button variant="danger" size="sm" loading={busyAction === "recover"} onClick={startEmergencyRecovery}>
              {busyAction === "recover" ? "Recovering…" : "Emergency recovery"}
            </Button>
          </div>
        </div>
        </details>

        {invalidProfiles.length > 0 && isAdvanced && (
          <div className="connection-invalid-profiles" role="note">
            <p>Loaded profiles not runnable in this build:</p>
            <ul>
              {invalidProfiles.map((profile) => (
                <li key={profile.name}>
                  <strong dir="ltr">
                    <TruncatedText text={profile.name} maxChars={40} dir="ltr" />
                  </strong>
                  {profile.error ? (
                    <>
                      {" — "}
                      <TruncatedText text={profile.error} maxChars={110} />
                    </>
                  ) : null}
                </li>
              ))}
            </ul>
          </div>
        )}
        {invalidProfiles.length > 0 && !isAdvanced && (
          <p className="ui-field__hint">
            {invalidProfiles.length} loaded profile(s) are not runnable in this build. Switch to Advanced UI to inspect diagnostics or manage them in Profiles.
          </p>
        )}
      </Panel>
  );

  const testPanel = (
      <Panel
        className="connection-test-panel"
        title="Network testing"
        tone="raised"
        description={layout === "detailed" ? "Test your connection and profile performance." : undefined}
        actions={!compact && onNavigate
          ? <Button size="sm" icon={<Icon name="activity" size={15} />} onClick={() => onNavigate("route-tester")}>Open Network Testing</Button>
          : undefined}
        shortcut="connection.profile-test"
      >
        <details
          className="connection-disclosure connection-testing-disclosure"
          open={!compact ? true : undefined}
        >
          <summary className="connection-disclosure__summary">
            <span>Profile test and connection tests</span>
            <span className="ui-field__hint">Optional</span>
          </summary>
        <div className="connection-profile-test">
          <TextField
            label="Profile test URL"
            shortcut="connection.profile-test-url"
            ltr
            value={testUrl}
            onChange={(event) => setTestUrl(event.target.value)}
          />
          <Button
            shortcut="connection.profile-test-run"
            loading={testingProfile}
            disabled={profileTestDisabled}
            onClick={runProfileTest}
          >
            Test URL &amp; ping
          </Button>
        </div>
        {(!testProfile || !webUrl || layout === "detailed") && (
          <p className="ui-field__hint">
            {!testProfile ? "Select a valid profile to test." : !webUrl
              ? "Enter an HTTP or HTTPS address without login details."
              : <>Test <bdi>{testProfile}</bdi> without switching your connection.
                {active ? " Choose how to reach the profile server before sending test traffic."
                  : " TCP ping measures how long the profile takes to open. URL time includes the website’s reply."}</>}
          </p>
        )}
        <div role="status" className="connection-test-result__detail">
          {profileCheck && <>
            {previousProfileCheck && <span>Last test for <bdi>{profileCheck.profile}</bdi> · </span>}
            {profileCheck.error || (profileCheck.job
              ? <><StatusBadge status={profileCheck.job.status} /> {connectionTestSummary(profileCheck.job)}</>
              : "Opening profile…")}
          </>}
        </div>

        {profileCheck && activeTestKind === null && !runningAll &&
          <div className="ui-actions-end"><Button size="sm" onClick={clearProfileCheck}>Clear profile test</Button></div>}

        <details
          className="connection-advanced-tests"
          open={advancedTestsOpen}
          onToggle={(event) => setAdvancedTestsOpen(event.currentTarget.open)}
        >
          <summary>{layout === "compact" ? "Connection tests" : "Advanced · Connection tests"}</summary>
          {advancedTestsOpen && (
            <Panel
              title={layout === "detailed" ? "Connection tests" : undefined}
              guidance={layout === "detailed"
                ? "Quick checks through the active connection. Each test explains what it measures and shows a plain-language result."
                : undefined}
              actions={<>
                {(testError || Object.keys(testResults).length > 0) && activeTestKind === null && !runningAll &&
                  <Button size="sm" onClick={() => clearConnectionTestResults()}>Clear results</Button>}
                <Button
                  variant="primary"
                  shortcut="connection.test-all"
                  loading={runningAll}
                  disabled={!active || activeTestKind !== null || runningAll}
                  onClick={() => { void runAll(advancedTestUrl); }}
                >
                  Test all
                </Button>
              </>}
            >
              {testError && <ErrorBanner message={testError} />}
              <TestUrlField
                label={layout === "compact" ? "Test URL / UDP endpoint" : "Test URL or UDP echo endpoint"}
                shortcut="connection.test-url"
                presetShortcut="connection.test-preset"
                value={advancedTestUrl}
                onChange={setAdvancedTestUrl}
                essentialHint
                hint={
                  layout === "compact" ? "HTTP(S) or udp://host:port."
                  : <span>
                    URL / Ping uses http:// or https://. TCP speed tests use built-in HTTP test
                    endpoints. UDP speed tests use the built-in STUN round-trip by default; enter
                    udp://host:port to use a custom UDP echo server.
                  </span>
                }
              />
              {!active && (
                <p className="ui-field__hint" role="status">
                  {layout === "compact" ? "Connect to run these tests."
                    : "Connect to run the full suite. The Profile test URL field works while disconnected."}
                </p>
              )}
              {runningAll && (
                <p className="ui-field__hint" role="status">
                  Running all tests one by one
                  {activeTestKind
                    ? `: ${CONNECTION_QUICK_TESTS.find((test) => test.kind === activeTestKind)?.label ?? activeTestKind}`
                    : "…"}
                  {layout === "detailed" && ". This keeps running if you switch screens."}
                </p>
              )}
              <div className="connection-tests-grid">
                {CONNECTION_QUICK_TESTS.map((test) => {
                  const job = testResults[test.kind];
                  return (
                    <div className="connection-test-card" key={test.kind}>
                      <Button
                        size="sm"
                        shortcut={`connection.test.${test.kind}`}
                        variant={test.kind === "url" ? "primary" : "secondary"}
                        loading={activeTestKind === test.kind}
                        disabled={
                          !active ||
                          runningAll ||
                          (activeTestKind !== null && activeTestKind !== test.kind)
                        }
                        onClick={() => startQuickTest(test.kind)}
                      >
                        {test.label}
                      </Button>
                      {layout === "detailed" &&
                        <p className="ui-field__hint connection-test-card__description">{test.description}</p>}
                      {job && (
                        <div className="connection-test-result" role="status">
                          <StatusBadge status={job.status} />
                          <span className="connection-test-result__detail" dir="auto">
                            <TruncatedText text={connectionTestSummary(job)} maxChars={120} />
                          </span>
                          {activeTestKind === null && !runningAll && (
                            <Button size="sm" aria-label={`Clear ${test.label} result`}
                              onClick={() => clearConnectionTestResults(test.kind)}>Clear result</Button>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
              {layout === "detailed" && <div className="connection-test-tip" role="note">
                <strong>New to network tests?</strong>
                <p>
                  Start with <strong>URL / Ping</strong> to confirm your connection answers. TCP
                  download/upload measure speed through the active tunnel. UDP tests use the
                  built-in STUN round-trip by default, or a custom echo endpoint
                  (<code>udp://host:port</code>) if you enter one. The DNS test checks that names
                  resolve through your profile's resolver (falling back to a tunneled public DNS
                  resolver when the profile has none configured). <strong>Test all</strong> runs
                  every test one by one and keeps going if you switch screens. Running tests never
                  changes your connection.
                </p>
              </div>}
            </Panel>
          )}
        </details>
        </details>
      </Panel>
  );

  const liveTrafficPanel = (
      <Panel
        className="connection-live-traffic-panel"
        title="Live traffic"
        tone="raised"
        guidance="Speed is calculated from the core's session byte counters while this screen collects samples. Latency comes from the last URL / Ping test."
        shortcut="connection.live-traffic"
        actions={<Badge tone={active ? "success" : "neutral"}>{active ? "Live" : "Idle"}</Badge>}
      >
        <div className="connection-live-traffic">
          <div
            className="connection-live-traffic__chart"
            data-traffic-state={active ? "active" : "idle"}
            role="img"
            aria-label={active
              ? "Live traffic samples collected while this screen is open"
              : "No live traffic while disconnected"}
          >
            {active && trafficSamples.length >= 2 ? (
              <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
                <polyline className="connection-live-chart__line connection-live-chart__line--down" points={trafficPoints("down")} />
                <polyline className="connection-live-chart__line connection-live-chart__line--up" points={trafficPoints("up")} />
              </svg>
            ) : (
              <div className="connection-live-traffic__placeholder">
                <Icon name="activity" size={28} />
                <p>{active ? "Waiting for traffic samples…" : "Connect to see live traffic"}</p>
              </div>
            )}
          </div>
          <p className="connection-live-traffic__legend">
            <span><i className="connection-live-chart__swatch connection-live-chart__swatch--down" aria-hidden="true" />Download</span>
            <span><i className="connection-live-chart__swatch connection-live-chart__swatch--up" aria-hidden="true" />Upload</span>
            {trafficSamples.length > 0 && (
              <span className="ui-field__hint">
                Last {trafficSamples.length} sample{trafficSamples.length === 1 ? "" : "s"}
              </span>
            )}
          </p>
          <dl className="connection-live-metrics">
            <div>
              <dt>Download</dt>
              <dd dir="ltr">{formatRate(liveDownRate)}</dd>
            </div>
            <div>
              <dt>Upload</dt>
              <dd dir="ltr">{formatRate(liveUpRate)}</dd>
            </div>
            <div>
              <dt>Duration</dt>
              <dd dir="ltr">{liveDuration}</dd>
            </div>
            <div>
              <dt>Latency</dt>
              <dd dir="ltr">{latencyText ?? "—"}</dd>
            </div>
          </dl>
        </div>
      </Panel>
  );

  const sessionDetailsInspector = (
      <aside
        id="connection-session-details"
        className="connection-inspector"
        aria-label="Session details"
        hidden={!connectionDetailsOpen}
      >
        <header className="connection-inspector__header">
          <div>
            <h2 className="connection-inspector__title">Session details</h2>
            <p className="ui-field__hint">
              {active ? "Live session values reported by the core." : "Lifetime totals remain visible while disconnected."}
            </p>
          </div>
          <div className="connection-inspector__actions">
            <Button
              size="sm"
              variant="ghost"
              aria-label={connectionDetailsPinned ? "Unpin session details" : "Pin session details"}
              aria-pressed={connectionDetailsPinned}
              onClick={() => setConnectionDetailsPinned(!connectionDetailsPinned)}
            >
              {connectionDetailsPinned ? "Pinned" : "Pin"}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              aria-label="Close session details"
              onClick={() => setConnectionDetailsOpen(false)}
            >
              Close
            </Button>
          </div>
        </header>
        <section className="connection-inspector__section" aria-label="Connection security">
          <h3 className="connection-inspector__heading">Connection security</h3>
          {active && !unreachable ? (
            <PostQuantumConnection status={status.post_quantum} />
          ) : (
            <>
              <dl className="connection-security">
                <div>
                  <dt>{t("pq.keyExchange")}</dt>
                  <dd>—</dd>
                </div>
                <div>
                  <dt>{t("pq.authentication")}</dt>
                  <dd>—</dd>
                </div>
              </dl>
              <p className="ui-field__hint">Connect to verify key exchange and peer authentication.</p>
            </>
          )}
          {status.tls_negotiations && status.tls_negotiations.length > 0 && (
            <dl className="connection-metrics__grid">
              {status.tls_negotiations.map((negotiation) => (
                <KeyValue key={negotiation.outbound} label={`TLS ${negotiation.outbound}`}>
                  <span dir="ltr">
                    {negotiation.key_exchange}
                    {negotiation.reality_pqv_verified ? " · REALITY verified" : ""}
                  </span>
                </KeyValue>
              ))}
            </dl>
          )}
        </section>
        <Panel title="Traffic" tone="raised" shortcut="connection.traffic">
          <div className="connection-traffic-routes">
            {(["proxy", "direct"] as const).map((outcome) => {
              const bytes = status.session_bytes_by_decision?.[outcome];
              const title = outcome === "proxy" ? "Traffic Proxy" : "Traffic Direct";
              return (
                <section key={outcome} className="connection-traffic-route" aria-label={title}>
                  <h3>{title}</h3>
                  {layout === "detailed" &&
                    <p className="ui-field__hint">{outcome === "proxy" ? "Through the proxy" : "Direct to the destination"}</p>}
                  <dl className="connection-metrics__grid">
                    <KeyValue label="Uploaded"><span dir="ltr">{bytes ? formatBytes(bytes.up) : "—"}</span></KeyValue>
                    <KeyValue label="Downloaded"><span dir="ltr">{bytes ? formatBytes(bytes.down) : "—"}</span></KeyValue>
                  </dl>
                </section>
              );
            })}
          </div>
          <dl className="connection-metrics__grid">
            <KeyValue label="Uploaded (session)">
              <span dir="ltr">{formatBytes(status.bytes_up)}</span>
            </KeyValue>
            <KeyValue label="Downloaded (session)">
              <span dir="ltr">{formatBytes(status.bytes_down)}</span>
            </KeyValue>
            <KeyValue label="Lifetime uploaded">
              <span dir="ltr">{formatBytes(status.lifetime_bytes_up ?? 0)}</span>
            </KeyValue>
            <KeyValue label="Lifetime downloaded">
              <span dir="ltr">{formatBytes(status.lifetime_bytes_down ?? 0)}</span>
            </KeyValue>
            <KeyValue label="Active duration">
              <span dir="ltr">
                {active && status.since
                  ? formatDuration(Math.max(0, clockSeconds - status.since))
                  : "—"}
              </span>
            </KeyValue>
            <KeyValue label="Runtime generation"><span dir="ltr">{status.generation}</span></KeyValue>
            <KeyValue label="Open connections">
              <span dir="ltr">{status.active_connections ?? 0} / {maxConnections}</span>
            </KeyValue>
          </dl>
        </Panel>
        {isAdvanced && (
          <Panel title="Mode and identity" tone="raised" shortcut="connection.identity">
            <dl className="connection-metrics__grid">
              <KeyValue label="Mode">
                <Badge tone={proxyMode ? "accent" : "info"}>
                  {proxy?.mode ?? connectionMode}
                </Badge>
              </KeyValue>
              <KeyValue label="Resolver">
                <span dir="ltr">
                  <TruncatedText text={status.resolver ?? "not bound"} maxChars={40} dir="ltr" />
                </span>
              </KeyValue>
              <KeyValue label="Local proxy">
                {proxy?.running ? (
                  <span dir="ltr">
                    <TruncatedText
                      text={`${proxy.bind} (${proxy.protocols.join(", ")})`}
                      maxChars={48}
                      dir="ltr"
                    />
                  </span>
                ) : (
                  <span>
                    <TruncatedText text={proxy?.detail ?? "not running"} maxChars={64} />
                  </span>
                )}
              </KeyValue>
            </dl>
          </Panel>
        )}
      </aside>
  );

  return (
    <div className="connection-screen" data-connection-state={phase}>
      <LiveRegion message={starting ? startupText : headline} />
      {unreachable && <p role="alert">Core unavailable. Connection and network settings are unconfirmed.</p>}
      {error && !busyAction && <ErrorBanner message={error} action={<Button size="sm" onClick={retry} shortcut="connection.retry">Retry</Button>} />}
      <div className="connection-layout">
        <div className="connection-layout__hero">{connectionPanel}</div>
        <div className={`connection-layout__body${connectionDetailsOpen ? " connection-layout__body--details-open" : ""}`}>
          <div className="connection-main">
            {liveTrafficPanel}
            {compact && (
              <div className="connection-quick-actions ui-action-surface" role="group" aria-label="Connection actions">
                <Button size="sm" icon={<Icon name="activity" size={15} />} loading={testingProfile}
                  disabled={profileTestDisabled} onClick={runProfileTest}>Test URL &amp; ping</Button>
                {onNavigate && (
                  <Button size="sm" icon={<Icon name="route" size={15} />}
                    onClick={() => onNavigate("route-tester")}>Open Network Testing</Button>
                )}
                {!subscriptionManaged && (
                  <div className="connection-quick-actions__profile ui-actions-end">
                    <Button size="sm" disabled={unreachable || profileBusy || !displayedSelection}
                      onClick={() => void exportProfile()}>Export profile</Button>
                    <Button size="sm" icon={<Icon name="plus" size={14} />}
                      disabled={unreachable || profileBusy} onClick={() => setProfileDialog("import")}>Import profile</Button>
                  </div>
                )}
              </div>
            )}
            {testPanel}
            {connectionModePanel}
            {isAdvanced && (tunCapability || systemProxyCapability) && (
              <Panel title="Backend readiness" shortcut="connection.readiness" guidance="Capability flags reported by the daemon for this build/platform.">
                <ul className="connection-capabilities">
                  {[tunCapability, systemProxyCapability].filter(Boolean).map((capability) => (
                    <li key={capability!.key}>
                      <StatusBadge status={capability!.supported ? "supported" : "unimplemented"} />
                      <span className="ui-code" dir="ltr">
                        <TruncatedText text={capability!.key} maxChars={40} dir="ltr" />
                      </span>
                      <TruncatedText text={capability!.detail} maxChars={120} />
                    </li>
                  ))}
                </ul>
                {!active && onOpenPermissions && (
                  <div>
                    <Button shortcut="connection.permissions" onClick={onOpenPermissions}>Review permissions and onboarding</Button>
                  </div>
                )}
              </Panel>
            )}
          </div>
          {sessionDetailsInspector}
        </div>
      </div>

      <CoreUpdateNotice
        initial={initialCoreUpdate}
        connected={active || starting}
        refreshKey={`${status.state}:${status.profile ?? ""}`}
      />

      <DialogPresence present={Boolean(profileToTest)}>
        {profileToTest && (
          <ProfileTestsDialog stayOpen profiles={[profileToTest]} defaultUrl={testUrl} onClose={() => setProfileToTest(null)} />
        )}
      </DialogPresence>
      <DialogPresence present={profileDialog === "import"}>
        {profileDialog === "import" && (
          <ProfileImportDialog group={selectedGroup} onImported={importedProfile}
            onSubscriptionAdded={addedSubscription} onClose={closeProfileDialog} />
        )}
      </DialogPresence>
      <Dialog
        open={profileDialog === "export"}
        title="Export profile"
        onClose={closeProfileDialog}
        footer={<DialogActions dismiss={<Button disabled={profileBusy} onClick={closeProfileDialog}>Close</Button>}
          actions={null} />}
      >
        {profileError && <ErrorBanner message={profileError} />}
        {shareLink ? <SharePanel link={shareLink} /> : profileBusy ? <p role="status">Preparing share link…</p> : null}
      </Dialog>

      <Dialog
        open={confirmDisconnect}
        title="Disconnect while system proxy is active?"
        onClose={() => setConfirmDisconnect(false)}
        footer={<DialogActions dismiss={
          <Button onClick={() => setConfirmDisconnect(false)}>Stay connected</Button>
        } actions={
          <Button variant="danger" onClick={() => disconnect(true)}>Disconnect and restore proxy</Button>
        } />}
      >
        <p>
          Disconnecting tears down the tunnel and restores the system proxy settings captured
          before connecting. Traffic stops flowing until you reconnect.
        </p>
      </Dialog>

      {recoverySession && (
        <RecoverySessionDialog
          session={recoverySession}
          showLogs={isAdvanced}
          onConfirm={() => void confirmRecoveryFinding()}
          onCancelConfirmation={cancelRecoveryConfirmation}
          onClose={() => closeRecoverySession("Recovery logs are saved in Logs & Events.")}
        />
      )}
    </div>
  );
};
