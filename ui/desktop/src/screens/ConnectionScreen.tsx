import { notify } from "../notifications";
import { useEffect, useRef, useState } from "react";
import {
  profilesApi,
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
import type { ScreenId } from "../navigation";
import { CoreUpdateNotice } from "./CoreUpdateNotice";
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
  initialAdvancedTestsOpen?: boolean;
  initialProxy?: ProxyStatusResponse;
  initialCapabilities?: CapabilityView[];
  initialMode?: string;
  initialDismissedTips?: string[];
  initialCoreUpdate?: CoreUpdateStatus;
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
  initialAdvancedTestsOpen,
  initialProxy,
  initialCapabilities,
  initialMode,
  initialDismissedTips,
  initialCoreUpdate,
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

  const act = async (kind: ConnectionAction, profile?: string, force = false) => {
    if (pending.current === "recover" || (pending.current && kind === "up")
      || (pending.current === "down" && kind === "down")) return;
    const id = ++actionId.current;
    pending.current = kind;
    if (kind === "up") setConnectStarted(Math.floor(Date.now() / 1000));
    if (kind === "recover") setLoading(false);
    setBusyAction(kind);
    setError(null);
    try {
      const response = await (kind === "recover" ? statusApi.recover()
        : kind === "up" ? statusApi.up(profile) : statusApi.down(force));
      if (id !== actionId.current) return;
      setStatus(response);
      setUnreachable(false);
      if (kind !== "up" && response.state === "idle") {
        notify(kind === "recover" ? "Core is idle. Check your network before reconnecting." : "Disconnected.");
        if (kind === "recover") retry();
      } else if (kind === "up" && response.state === "active") {
        notify(profile ? `Profile ${profile} is active.` : "Optimizer session is active.");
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
  const displayedProfile = optimizerMode
    ? null
    : busyAction === "up" ? selectedProfile : status.profile;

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

  return (
    <div className="connection-screen">
      <LiveRegion message={starting ? startupText : headline} />
      {unreachable && <p role="alert">Core unavailable. Connection and network settings are unconfirmed.</p>}
      {error && !busyAction && <ErrorBanner message={error} action={<Button size="sm" onClick={retry} shortcut="connection.retry">Retry</Button>} />}

      <Panel
        title={t("connection.title")}
        description={headline}
        actions={<>
          <StatusBadge status={waitingToReconnect ? "reconnecting" : phase} />
          <Button size="sm" shortcut="connection.refresh" disabled={busyAction !== null || profileBusy} onClick={refreshStatus}>{t("common.refresh")}</Button>
        </>}
        shortcut="connection.status"
      >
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
            label={active || waitingToReconnect ? "Profile to use" : t("connection.profile")}
            shortcut="connection.profile"
            value={displayedSelection?.name ?? ""}
            disabled={groupLocked || validProfiles.length === 0 || profileBusy || unreachable}
            onChange={(event) => setSelectedProfile(event.target.value)}
            hint={optimizerMode
              ? "Optimizer only routes directly and needs no VPN profile or server."
              : groupLocked ? "A connection change is in progress." : active || waitingToReconnect
              ? "Choose another profile, then select Switch profile."
              : status.last_profile && status.last_profile === displayedSelection?.name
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
            description={optimizerMode
              ? "Optimizer only needs no VPN profile. Import one only if you also want a VPN connection."
              : subscriptionManaged ? "Refresh this group from its subscription link in Profiles." : "Import a share link or configuration into this group to connect."}
          />
        )}
        <div className="connection-hero">
          <div className="connection-hero__summary">
            <p className="connection-phase">
              {starting ? startupText : headline}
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
            {optimizerMode && (starting || active) && (
              <p className="ui-field__hint">
                {active
                  ? "Optimizer only is active: every flow routes directly with DNS optimization and packet priority; no VPN outbound is used."
                  : "Starting Optimizer only without dialing a VPN profile or server."}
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

        {active && !unreachable && <PostQuantumConnection status={status.post_quantum} />}

        <div className="connection-recovery">
          <p className="ui-field__hint">
            If connecting or disconnecting gets stuck, stop the session and restart the core if needed.
          </p>
          <Button variant="danger" size="sm" loading={busyAction === "recover"} onClick={() => void act("recover")}>
            {busyAction === "recover" ? "Recovering…" : "Emergency recovery"}
          </Button>
        </div>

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
            onClick={() => {
              if (!testProfile) return;
              if (active) setProfileToTest(testProfile);
              else startTest("url", testUrl, { profile: testProfile, active });
            }}
          >
            Test URL &amp; ping
          </Button>
        </div>
        <p className="ui-field__hint">
          {!testProfile ? "Select a valid profile to test." : !webUrl
            ? "Enter an HTTP or HTTPS address without login details."
            : <>Test <bdi>{testProfile}</bdi> without switching your connection.
              {active ? " Choose how to reach the profile server before sending test traffic."
                : " TCP ping measures how long the profile takes to open. URL time includes the website’s reply."}</>}
        </p>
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
          <summary>Advanced · Connection tests</summary>
          {advancedTestsOpen && (
            <Panel
              title="Connection tests"
              description="Quick checks through the active connection. Each test explains what it measures and shows a plain-language result."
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
              const bytes = status.session_bytes_by_decision?.[outcome];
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

      <CoreUpdateNotice
        initial={initialCoreUpdate}
        connected={active || starting}
        refreshKey={`${status.state}:${status.profile ?? ""}`}
      />

      {profileToTest && (
        <ProfileTestsDialog stayOpen profiles={[profileToTest]} defaultUrl={testUrl} onClose={() => setProfileToTest(null)} />
      )}
      {profileDialog === "import" && (
        <ProfileImportDialog group={selectedGroup} onImported={importedProfile}
          onSubscriptionAdded={addedSubscription} onClose={closeProfileDialog} />
      )}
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
    </div>
  );
};
