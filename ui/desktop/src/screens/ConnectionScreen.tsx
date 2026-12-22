import { notify } from "../notifications";
import { useEffect, useRef, useState } from "react";
import {
  networkApi,
  profilesApi,
  settingsApi,
  statusApi,
  type CapabilityView,
  type FlowSessionBytes,
  type ImportResponse,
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
  type NativeExtensionStatus,
} from "../bridge/client";
import { shouldPoll } from "../polling";
import { TruncatedText } from "../components/TruncatedText";
import { PostQuantumConnection } from "../postQuantum";
import { useI18n } from "../i18n";
import {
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
  TextAreaField,
  TextField,
} from "../components/ui";
import { SharePanel } from "../share";
import { TestUrlField } from "../components/TestUrlField";
import { describeFailure } from "./SettingsScreen";
import { useUiMode } from "../uiMode";
import type { ScreenId } from "../navigation";
import {
  connectionModeCapabilityIssue,
  connectionModeForPlatform,
  connectionModeOption,
  connectionModeOptionsForPlatform,
  nativeMacSetupIssue,
  nativeMacSetupReady,
} from "../connectionModes";
import { currentPlatform } from "../platform";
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
  initialTraffic?: FlowSessionBytes;
  initialAdvancedTestsOpen?: boolean;
  initialProxy?: ProxyStatusResponse;
  initialCapabilities?: CapabilityView[];
  initialMode?: string;
  initialDismissedTips?: string[];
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

export const connectionPhase = (status: StatusResponse, busyAction: "up" | "down" | null): ConnectionPhase => {
  if (busyAction === "down" || status.state === "stopping") return "stopping";
  if (busyAction === "up" || status.state === "starting") return "starting";
  if (status.state === "active") return "active";
  if (status.state === "error") return "error";
  return "idle";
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

const startupMessage = (stage?: string | null): string => {
  switch (stage) {
    case "preparing": return "Preparing the selected profile";
    case "server": return "Resolving the VPN server address";
    case "resolver": return "Starting the local DNS resolver";
    case "routes": return "Installing tunnel routes, firewall rules and DNS capture";
    case "readiness": return "Checking the VPN server and DNS in parallel";
    case "dns_reply": return "Waiting for a DNS answer. The VPN server accepted TCP.";
    case "server_reply": return "Waiting for the VPN server to accept TCP. DNS answered.";
    case "probes": return "Running DNS, egress and packet transfer checks";
    case "invariants": return "Checking tunnel safeguards";
    case "proxy": return "Starting the local proxy";
    case "system_proxy": return "Applying system proxy settings";
    default: return "Waiting for the core to finish starting";
  }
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

export const preferredConnectionProfile = (
  status: StatusResponse,
  profiles: ProfileView[],
): string => {
  const validNames = new Set(profiles.filter((profile) => profile.valid).map((profile) => profile.name));
  if (status.profile && validNames.has(status.profile)) return status.profile;
  const last = status.last_profile ?? null;
  if (last && validNames.has(last)) return last;
  return profiles.find((profile) => profile.valid)?.name ?? "";
};

export const ConnectionScreen = ({
  initialStatus,
  initialProfiles,
  initialGroups,
  initialTraffic,
  initialAdvancedTestsOpen = false,
  initialProxy,
  initialCapabilities,
  initialMode,
  initialDismissedTips,
  onOpenPermissions,
  onNavigate,
}: ConnectionScreenProps) => {
  const { t, formatBytes, formatDuration } = useI18n();
  const { isAdvanced } = useUiMode();
  const platform = currentPlatform();
  const isMac = platform === "macos";
  const modeOptions = connectionModeOptionsForPlatform(platform);
  const initialIdle = initialStatus ?? idleStatus;
  const [status, setStatus] = useState<StatusResponse>(initialIdle);
  const [profiles, setProfiles] = useState<ProfileView[]>(initialProfiles ?? []);
  const [groups, setGroups] = useState<ProfileGroupView[]>(initialGroups ?? []);
  const [chosenGroup, setChosenGroup] = useState<string | null>(null);
  const [routeTraffic, setRouteTraffic] = useState<{ generation: number; bytes: FlowSessionBytes } | null>(
    initialTraffic ? { generation: initialIdle.generation, bytes: initialTraffic } : null,
  );
  const [profileDialog, setProfileDialog] = useState<"import" | "export" | null>(null);
  const [profileBusy, setProfileBusy] = useState(false);
  const [profileError, setProfileError] = useState("");
  const [importSource, setImportSource] = useState("");
  const [importName, setImportName] = useState("");
  const [importResult, setImportResult] = useState<ImportResponse | null>(null);
  const [shareLink, setShareLink] = useState("");
  const [advancedTestsOpen, setAdvancedTestsOpen] = useState(initialAdvancedTestsOpen);
  const [proxy, setProxy] = useState<ProxyStatusResponse | null>(initialProxy ?? null);
  const [capabilities, setCapabilities] = useState<CapabilityView[]>(initialCapabilities ?? []);
  const [connectionMode, setConnectionMode] = useState<string>(() =>
    connectionModeForPlatform(initialMode ?? initialProxy?.mode ?? "tun", platform),
  );
  const [dismissedTips, setDismissedTips] = useState<string[]>(
    initialDismissedTips ?? readDismissedTips(),
  );
  const [modeBusy, setModeBusy] = useState(false);
  const [selectedProfile, setSelectedProfile] = useState<string>(() =>
    preferredConnectionProfile(initialIdle, initialProfiles ?? []),
  );
  const [loading, setLoading] = useState(!initialStatus);
  const actionId = useRef(0);
  const pending = useRef<"up" | "down" | null>(null);
  const [unreachable, setUnreachable] = useState(false);
  const [busyAction, setBusyAction] = useState<"up" | "down" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  const [connectStarted, setConnectStarted] = useState<number | null>(null);
  const [clockSeconds, setClockSeconds] = useState(() => Math.floor(Date.now() / 1000));
  const [testUrl, setTestUrl] = useState(DEFAULT_CONNECTION_TEST_URL);
  const [advancedTestUrl, setAdvancedTestUrl] = useState(DEFAULT_CONNECTION_TEST_URL);
  const [maxConnections, setMaxConnections] = useState(384);
  const [nativeStatus, setNativeStatus] = useState<NativeExtensionStatus | null>(null);
  const {
    profileCheck,
    results: testResults,
    activeKind: activeTestKind,
    runningAll,
    error: testError,
    startTest,
    runAll,
  } = useConnectionTests();

  const refresh = async () => {
    const id = actionId.current;
    const [nextStatus, nextProxy] = await Promise.all([statusApi.status(), statusApi.proxy().catch(() => null)]);
    if (id !== actionId.current) return;
    setUnreachable(false);
    setStatus(nextStatus);
    setProxy(nextProxy);
  };

  const retry = () => {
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
          setTestUrl(settingsResponse.settings.testing.url);
          setAdvancedTestUrl(settingsResponse.settings.testing.url);
          setMaxConnections(settingsResponse.settings.connection.max_connections ?? 384);
        }
        setSelectedProfile(preferredConnectionProfile(nextStatus, nextProfiles));
        setLoading(false);
      })
      .catch((failure) => {
        setUnreachable(true);
        setError(describeFailure(failure));
        setLoading(false);
      });
  };

  useEffect(() => {
    if (initialStatus) return;
    let alive = true;
    Promise.all([
      statusApi.status(),
      profilesApi.list(),
      profilesApi.groups(),
      statusApi.proxy().catch(() => null),
      settingsApi.capabilities().catch(() => ({ capabilities: [] as CapabilityView[] })),
      settingsApi.get().catch(() => null),
    ])
      .then(([nextStatus, nextProfiles, nextGroups, nextProxy, capabilityResponse, settingsResponse]) => {
        if (!alive) return;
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
          setTestUrl(settingsResponse.settings.testing.url);
          setAdvancedTestUrl(settingsResponse.settings.testing.url);
          setMaxConnections(settingsResponse.settings.connection.max_connections ?? 384);
        }
        setSelectedProfile(preferredConnectionProfile(nextStatus, nextProfiles));
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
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

  useEffect(() => {
    if (initialStatus || !active) return;
    let alive = true;
    let polling = false;
    const poll = async () => {
      if (!shouldPoll() || polling) return;
      polling = true;
      try {
        const { generation, summary } = await networkApi.connections();
        if (alive) setRouteTraffic(summary ? { generation, bytes: summary.session_bytes } : null);
      } catch {
        if (alive) setRouteTraffic(null);
      } finally {
        polling = false;
      }
    };
    void poll();
    const timer = window.setInterval(poll, 2000);
    return () => { alive = false; window.clearInterval(timer); };
  }, [initialStatus, active, status.generation]);

  useEffect(() => {
    if (phase !== "starting") setConnectStarted(null);
    if (!active && phase !== "starting") return;
    setClockSeconds(Math.floor(Date.now() / 1000));
    const timer = setInterval(() => setClockSeconds(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(timer);
  }, [active, phase]);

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

  const act = async (kind: "up" | "down" | "recover", profile?: string, force = false) => {
    const action = kind === "up" ? "up" : "down";
    if (pending.current === "down" || (pending.current && action === "up")) return;
    const id = ++actionId.current;
    pending.current = action;
    if (action === "up") setConnectStarted(Math.floor(Date.now() / 1000));
    setBusyAction(action);
    setError(null);
    try {
      const response = await (kind === "recover" ? statusApi.recover()
        : kind === "up" ? statusApi.up(profile) : statusApi.down(force));
      if (id !== actionId.current) return;
      setStatus(response);
      setUnreachable(false);
      if (action === "down" && response.state === "idle") {
        notify(kind === "recover" ? "Core is idle. Check your network before reconnecting." : "Disconnected.");
        if (kind === "recover") retry();
      } else if (action === "up" && response.state === "active") {
        notify(`Profile ${profile} is active.`);
      }
    } catch (failure) {
      if (id !== actionId.current) return;
      setError(describeFailure(failure));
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
  const lockedProfile = (active || starting || stopping) ? status.profile ?? selectedProfile : null;
  const preferredGroup = profiles.find((profile) => profile.name === (lockedProfile ?? selectedProfile))?.group;
  const selectedGroup = lockedProfile && preferredGroup ? preferredGroup
    : chosenGroup && groupOptions.has(chosenGroup) ? chosenGroup : preferredGroup ?? "local";
  const subscriptionManaged = groupOptions.get(selectedGroup)?.subscription_managed === true;
  const groupProfiles = profiles.filter((profile) => profile.group === selectedGroup);
  const validProfiles = groupProfiles.filter((profile) => profile.valid);
  const invalidProfiles = groupProfiles.filter((profile) => !profile.valid);
  const displayedSelection = validProfiles.find((profile) => profile.name === (lockedProfile ?? selectedProfile));
  const testProfile = active ? status.profile : displayedSelection?.name ?? null;
  const groupLocked = active || starting || stopping || busyAction !== null;
  const trafficBytes = active && routeTraffic?.generation === status.generation ? routeTraffic.bytes : null;
  const check = profileCheck && profileCheck.profile === testProfile &&
    profileCheck.active === active && profileCheck.url === testUrl.trim() ? profileCheck : null;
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
  const modeLocked = unreachable || active || busyAction !== null || starting || stopping || modeBusy;
  const osProxyMode = proxyMode || selectedMode.usesOsProxy;
  const startupText = busyAction === "up"
    ? isMac && selectedMode.usesTun && connectionMode !== "native"
      ? "Preparing the profile and checking tunnel helper permissions"
      : "Preparing the selected profile and requesting a connection"
    : startupMessage(status.startup_stage);
  const startedAt = connectStarted ?? status.since ?? clockSeconds;
  const displayedProfile = busyAction === "up" ? selectedProfile : status.profile;

  const closeProfileDialog = () => {
    if (profileBusy) return;
    setProfileDialog(null);
    setProfileError("");
    setImportSource("");
    setImportName("");
    setImportResult(null);
    setShareLink("");
  };

  const importProfile = async () => {
    if (profileBusy || subscriptionManaged || !importSource.trim()) return;
    setProfileBusy(true);
    setProfileError("");
    setImportResult(null);
    let saved = false;
    try {
      const result = await profilesApi.import(importSource.trim(), importName.trim() || undefined, selectedGroup);
      setImportResult(result);
      if (!result.valid) return;
      saved = true;
      setImportSource("");
      setImportName("");
      if (result.losses.length === 0) setProfileDialog(null);
      notify("Profile imported.");
      const [nextProfiles, nextGroups] = await Promise.all([profilesApi.list(), profilesApi.groups()]);
      setProfiles(nextProfiles);
      setGroups(nextGroups.groups);
      if (!groupLocked && result.name && nextProfiles.some((profile) => profile.name === result.name && profile.valid)) {
        setSelectedProfile(result.name);
      }
    } catch (failure) {
      if (saved) setError(describeFailure(failure));
      else setProfileError(describeFailure(failure));
    } finally {
      setProfileBusy(false);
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

  return (
    <div className="connection-screen">
      <LiveRegion message={starting ? startupText : connectionHeadline(phase)} />
      {unreachable && <p role="alert">Core unavailable. Connection and network settings are unconfirmed.</p>}
      {error && !busyAction && <ErrorBanner message={error} action={<Button size="sm" onClick={retry} shortcut="connection.retry">Retry</Button>} />}

      <Panel
        title={t("connection.title")}
        description={connectionHeadline(phase)}
        actions={<>
          <StatusBadge status={phase} />
          <Button size="sm" shortcut="connection.refresh" disabled={busyAction !== null || profileBusy} onClick={refreshStatus}>{t("common.refresh")}</Button>
        </>}
        shortcut="connection.status"
      >
        {status.state === "active" && !unreachable && <PostQuantumConnection status={status.post_quantum} />}
        <div className="connection-groups">
          <SelectField
            label="Groups"
            shortcut="connection.group"
            value={selectedGroup}
            disabled={groupLocked || profileBusy || unreachable}
            onChange={(event) => {
              setChosenGroup(event.target.value);
              setSelectedProfile("");
            }}
            hint={subscriptionManaged ? "Refresh this group from its subscription link in Profiles." : "Choose a group to see its profiles."}
          >
            {[...groupOptions.values()].map((group) => (
              <option key={group.name} value={group.name}>
                {group.name} · {group.subscription_managed ? "Subscription" : "Local"}
              </option>
            ))}
          </SelectField>
          <SelectField
            label={t("connection.profile")}
            shortcut="connection.profile"
            value={displayedSelection?.name ?? ""}
            disabled={groupLocked || validProfiles.length === 0 || profileBusy || unreachable}
            onChange={(event) => setSelectedProfile(event.target.value)}
            hint={groupLocked ? "Disconnect before switching profiles." : status.last_profile === displayedSelection?.name
              ? `Last connected profile remembered: ${status.last_profile}.`
              : "Choose a validated profile from this group."}
          >
            <option value="">Select a profile…</option>
            {validProfiles.map((profile) => (
              <option key={profile.name} value={profile.name}>{profile.name} ({profile.outbound ?? "outbound"})</option>
            ))}
          </SelectField>
        </div>
        {!subscriptionManaged && (
          <div className="connection-profile-actions">
            <Button shortcut="connection.import" disabled={unreachable || profileBusy} onClick={() => setProfileDialog("import")}>Import profile</Button>
            <Button shortcut="connection.export" disabled={unreachable || profileBusy || !displayedSelection} onClick={() => void exportProfile()}>Export profile</Button>
          </div>
        )}
        {validProfiles.length === 0 && (
          <EmptyState
            title="No valid profiles"
            description={subscriptionManaged ? "Refresh this group from its subscription link in Profiles." : "Import a share link or configuration into this group to connect."}
          />
        )}
        <div className="connection-hero">
          <div className="connection-hero__summary">
            <p className="connection-phase">
              {starting ? startupText : connectionHeadline(phase)}
            </p>
            {starting && (
              <p className="ui-field__hint">
                Elapsed <span dir="ltr">{formatDuration(Math.max(0, clockSeconds - startedAt))}</span>
              </p>
            )}
            {displayedProfile && (
              <p className="ui-field__hint">
                {active ? "Active profile" : "Profile"}{" "}
                <strong>
                  <TruncatedText text={displayedProfile} maxChars={48} dir="ltr" />
                </strong>
                {active && status.generation > 0 ? ` · generation ${status.generation}` : ""}
              </p>
            )}
            {status.last_exit_reason && phase === "error" && (
              <p className="connection-error" role="alert">
                <TruncatedText text={status.last_exit_reason} maxChars={120} />
              </p>
            )}
            {status.last_exit_reason && phase === "idle" && (
              <p className="ui-field__hint">Last teardown: {status.last_exit_reason}</p>
            )}
          </div>
          <div className="connection-hero__actions">
            {starting ? (
              <Button variant="danger" shortcut="connection.power" onClick={() => disconnect(true)}>
                Cancel connection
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
                  !displayedSelection ||
                  busyAction !== null ||
                  unreachable ||
                  stopping ||
                  nativeModeBlocked
                }
                onClick={() => { if (displayedSelection) void act("up", displayedSelection.name); }}
              >
                {stopping ? "Stopping…" : t("common.connect")}
              </Button>
            )}
          </div>
        </div>

        {(starting || stopping || phase === "error" || error) && (
          <div className="connection-recovery">
            <p className="ui-field__hint">
              If the connection stalls, stop the session and restart the app’s core if it exited.
              Wait for disconnection before switching profiles. Traffic may then use your normal network.
            </p>
            <Button variant="danger" size="sm" disabled={busyAction === "down"} onClick={() => void act("recover")}>
              Emergency recovery
            </Button>
          </div>
        )}

        <div className="connection-mode">
          <SelectField
            label="Connection mode"
            shortcut="connection.mode"
            value={connectionMode}
            disabled={modeLocked}
            onChange={(event) => changeMode(event.target.value)}
            hint={
              active
                ? "Disconnect before changing connection mode."
                : selectedModeIssue ?? selectedMode.description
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
              <TruncatedText text={selectedModeIssue} maxChars={140} />
            </p>
          )}
          {showNativeSetupTip && nativeSetupIssue && (
            <div className="connection-tip connection-tip--warning" role="note">
              <div className="connection-tip__body">
                <strong>Native macOS VPN profile (TUN) needs setup first</strong>
                <p className="ui-field__hint connection-tip__text">
                  <TruncatedText text={nativeSetupIssue} maxChars={200} />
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
                  {currentModeTip.body}
                </p>
              </div>
              <Button size="sm" shortcut="connection.hide-tip" onClick={() => hideModeTip(currentModeTip)}>
                Don't show this tip again
              </Button>
            </div>
          )}
        </div>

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

      <Panel title="Test" shortcut="connection.profile-test">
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
            disabled={!testProfile || !webUrl || unreachable || starting || stopping ||
              modeBusy || runningAll || activeTestKind !== null}
            onClick={() => testProfile && startTest("url", testUrl, { profile: testProfile, active })}
          >
            Test URL &amp; ping
          </Button>
        </div>
        <p className="ui-field__hint">
          {!testProfile ? "Select a valid profile to test." : !webUrl
            ? "Enter an HTTP or HTTPS address without login details."
            : <>Test through <bdi>{testProfile}</bdi> without switching your connection.
              TCP ping measures how long the profile takes to open. URL time includes the website’s reply.
              Profile tests always use the profile path and ignore Direct routing rules; use the site itself to verify a direct-routed address.</>}
        </p>
        <div role="status" className="connection-test-result__detail">
          {check && (check.error || (check.job
            ? <><StatusBadge status={check.job.status} /> {connectionTestSummary(check.job)}</>
            : "Opening profile…"))}
        </div>

        <details
          className="connection-advanced-tests"
          open={advancedTestsOpen}
          onToggle={(event) => setAdvancedTestsOpen(event.currentTarget.open)}
        >
          <summary data-shortcut="connection.tests">Advanced · Connection tests</summary>
          {advancedTestsOpen && (
            <Panel
              title="Connection tests"
              description="Quick checks through the active connection. Each test explains what it measures and shows a plain-language result."
              actions={
                <Button
                  variant="primary"
                  shortcut="connection.test-all"
                  loading={runningAll}
                  disabled={!active || activeTestKind !== null || runningAll}
                  onClick={() => { void runAll(advancedTestUrl); }}
                >
                  Test all
                </Button>
              }
            >
              {testError && <ErrorBanner message={testError} />}
              <TestUrlField
                label="Test URL or UDP echo endpoint"
                shortcut="connection.test-url"
                presetShortcut="connection.test-preset"
                value={advancedTestUrl}
                onChange={setAdvancedTestUrl}
                hint={
                  <span>
                    URL / Ping uses http:// or https://. TCP speed tests use built-in HTTP test
                    endpoints. UDP speed tests use the built-in STUN round-trip by default; enter
                    udp://host:port to use a custom UDP echo server.
                  </span>
                }
              />
              {!active && (
                <p className="ui-field__hint" role="status">
                  Connect to run the full suite. The Profile test URL field works while disconnected.
                </p>
              )}
              {runningAll && (
                <p className="ui-field__hint" role="status">
                  Running all tests one by one
                  {activeTestKind
                    ? `: ${CONNECTION_QUICK_TESTS.find((test) => test.kind === activeTestKind)?.label ?? activeTestKind}`
                    : "…"}
                  . This keeps running if you switch screens.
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
                      <p className="ui-field__hint connection-test-card__description">{test.description}</p>
                      {job && (
                        <div className="connection-test-result" role="status">
                          <StatusBadge status={job.status} />
                          <span className="connection-test-result__detail" dir="auto">
                            <TruncatedText text={connectionTestSummary(job)} maxChars={120} />
                          </span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
              <div className="connection-test-tip" role="note">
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
              </div>
            </Panel>
          )}
        </details>
      </Panel>

      <div className="connection-metrics">
        <Panel title="Traffic" tone="raised" shortcut="connection.traffic">
          <div className="connection-traffic-routes">
            {(["proxy", "direct"] as const).map((outcome) => {
              const bytes = trafficBytes?.[outcome];
              const title = outcome === "proxy" ? "Traffic Proxy" : "Traffic Direct";
              return (
                <section key={outcome} className="connection-traffic-route" aria-label={title}>
                  <h3>{title}</h3>
                  <p className="ui-field__hint">{outcome === "proxy" ? "Through the proxy" : "Direct to the destination"}</p>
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
      </div>

      {isAdvanced && (tunCapability || systemProxyCapability) && (
        <Panel title="Backend readiness" shortcut="connection.readiness" description="Capability flags reported by the daemon for this build/platform.">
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

      <Dialog
        open={profileDialog !== null}
        title={profileDialog === "export" ? "Export profile" : "Import profile"}
        onClose={closeProfileDialog}
        footer={<DialogActions dismiss={<Button disabled={profileBusy} onClick={closeProfileDialog}>Close</Button>}
          actions={profileDialog === "import" && (
            <Button variant="primary" loading={profileBusy} disabled={!importSource.trim()} onClick={() => void importProfile()}>
              Import &amp; validate
            </Button>
          )} />}
      >
        {profileError && <ErrorBanner message={profileError} />}
        {profileDialog === "import" ? (
          <>
            <p className="ui-field__hint">Paste a share link or configuration to add it to <bdi>{selectedGroup}</bdi>.</p>
            <TextAreaField label="Share link or JSONC configuration" rows={6} ltr value={importSource} onChange={(event) => setImportSource(event.target.value)} />
            <TextField label="Optional profile name" value={importName} onChange={(event) => setImportName(event.target.value)} />
            {importResult && (
              <ul>
                {importResult.diagnostics.map((item, index) => <li key={index}>{item.message}</li>)}
                {importResult.losses.map((item, index) => <li key={index}>{item.reason}</li>)}
              </ul>
            )}
          </>
        ) : shareLink ? <SharePanel link={shareLink} /> : profileBusy ? <p role="status">Preparing share link…</p> : null}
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
    </div>
  );
};
