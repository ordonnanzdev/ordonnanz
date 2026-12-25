import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import type { ProfileView, StatusResponse } from "./bridge/types";
import { nativeExtensionStatus, type NativeExtensionStatus } from "./bridge/client";
import {
  settingsApi,
  statusApi,
  type CapabilityView,
  type ProxyStatusResponse,
} from "./daemonApi";
import {
  connectionModeCapabilityIssue,
  connectionModeForPlatform,
  nativeMacSetupIssue,
  nativeMacSetupReady,
} from "./connectionModes";
import { preferredConnectionProfile } from "./connectionProfile";
import type { CoreStatusSnapshot, CoreStatusStore } from "./coreStatus";
import { useProfilesDirectory } from "./profilesDirectory";
import { currentPlatform, type DesktopPlatform } from "./platform";
import { describeFailure } from "./screens/SettingsScreen";
import { Button, Dialog, DialogActions } from "./components/ui";

export type QuickConnectionActionKind = "connect" | "disconnect" | "cancel" | "open";

export interface QuickConnectionActionView {
  kind: QuickConnectionActionKind;
  label: string;
  variant: "primary" | "danger" | "secondary";
  disabled: boolean;
  loading: boolean;
  title: string;
}

type BusyAction = "up" | "down" | null;

/** Resolve the quick-access action while keeping lifecycle guards and fallbacks explicit. */
export const quickConnectionActionView = ({
  status,
  unavailable,
  profiles,
  profilesLoaded,
  busyAction,
  confirming,
  blocked,
}: {
  status: StatusResponse | null;
  unavailable: boolean;
  profiles: ProfileView[];
  profilesLoaded: boolean;
  busyAction: BusyAction;
  confirming: boolean;
  blocked: boolean;
}): QuickConnectionActionView => {
  if (busyAction === "up") {
    return {
      kind: "connect",
      label: "Connecting…",
      variant: "primary",
      disabled: true,
      loading: true,
      title: "Connecting…",
    };
  }
  if (busyAction === "down") {
    const cancelling = status?.state === "starting";
    return {
      kind: cancelling ? "cancel" : "disconnect",
      label: cancelling ? "Cancelling…" : "Disconnecting…",
      variant: "danger",
      disabled: true,
      loading: true,
      title: cancelling ? "Cancelling the connection attempt…" : "Disconnecting…",
    };
  }
  if (unavailable || !status) {
    return {
      kind: "open",
      label: "Open Connection",
      variant: "secondary",
      disabled: false,
      loading: false,
      title: unavailable
        ? "Connection status is unavailable. Open Connection for details."
        : "Connection status is loading. Open Connection for details.",
    };
  }
  if (status.state === "stopping") {
    return {
      kind: "disconnect",
      label: "Disconnecting…",
      variant: "danger",
      disabled: true,
      loading: true,
      title: "Disconnecting and restoring network state.",
    };
  }
  if (status.state === "active") {
    return {
      kind: "disconnect",
      label: "Disconnect",
      variant: "danger",
      disabled: confirming,
      loading: false,
      title: "Disconnect the active connection.",
    };
  }
  if (status.state === "starting") {
    return {
      kind: "cancel",
      label: "Cancel connection",
      variant: "danger",
      disabled: false,
      loading: false,
      title: "Cancel the connection attempt and restore network state.",
    };
  }
  const openFallback = (title: string): QuickConnectionActionView => ({
    kind: "open",
    label: "Open Connection",
    variant: "secondary",
    disabled: false,
    loading: false,
    title,
  });
  if (status.state === "error" && status.reconnect_pending === true) {
    return {
      kind: "disconnect",
      label: "Disconnect",
      variant: "danger",
      disabled: confirming,
      loading: false,
      title: "Stop waiting to reconnect and clear the connection.",
    };
  }
  if (status.profile_switch_guard === true) {
    return openFallback("Profile switch protection is held. Open Connection to retry or release it.");
  }
  if (status.state !== "idle" && status.state !== "error") {
    return openFallback("Connection state is unknown. Open Connection for details.");
  }
  if (blocked) return openFallback("Open Connection to finish the required connection step.");
  if (profilesLoaded && !profiles.some((profile) => profile.valid)) {
    return openFallback("No valid profile is available. Open Connection to choose or import one.");
  }
  return {
    kind: "connect",
    label: "Connect",
    variant: "primary",
    disabled: false,
    loading: false,
    title: "Connect using the selected profile.",
  };
};

export interface QuickConnectResolution {
  ok: boolean;
  profile: string | null;
  optimizer: boolean;
  reason: string | null;
}

/** Validate profile selection, mode capability and native setup before dialing. */
export const resolveQuickConnect = ({
  status,
  profiles,
  mode,
  capabilities,
  nativeStatus,
  requestedProfile,
  platform = currentPlatform(),
}: {
  status: StatusResponse;
  profiles: ProfileView[];
  mode: string;
  capabilities: CapabilityView[];
  nativeStatus: NativeExtensionStatus | null;
  requestedProfile?: { name: string } | null;
  platform?: DesktopPlatform;
}): QuickConnectResolution => {
  const normalizedMode = connectionModeForPlatform(mode, platform);
  const optimizer = normalizedMode === "optimizer";
  const issue = connectionModeCapabilityIssue(normalizedMode, capabilities);
  if (issue) return { ok: false, profile: null, optimizer, reason: issue };
  if (optimizer) return { ok: true, profile: null, optimizer: true, reason: null };
  const requested = requestedProfile?.name
    ? profiles.find((profile) => profile.name === requestedProfile.name && profile.valid)?.name ?? ""
    : "";
  const profile = requested || preferredConnectionProfile(status, profiles);
  if (!profile) {
    return {
      ok: false,
      profile: null,
      optimizer: false,
      reason: "No valid profile is available. Open Connection to choose or import one.",
    };
  }
  if (platform === "macos" && normalizedMode === "native") {
    if (!nativeMacSetupReady(true, nativeStatus)) {
      return {
        ok: false,
        profile: null,
        optimizer: false,
        reason: nativeMacSetupIssue(true, nativeStatus)
          ?? "Native macOS VPN setup is not ready. Open Permissions to finish setup.",
      };
    }
  }
  return { ok: true, profile, optimizer: false, reason: null };
};

export const proxyUsesOsProxy = (proxy: ProxyStatusResponse | null): boolean =>
  proxy?.mode === "system-proxy" || proxy?.mode === "tun+system-proxy";

export interface ConnectionActionsValue {
  busyAction: BusyAction;
  confirmingDisconnect: boolean;
  error: string | null;
  blockedReason: string | null;
  toggleConnection: () => Promise<void>;
  confirmDisconnect: () => Promise<void>;
  cancelDisconnect: () => void;
}

const ConnectionActionsContext = createContext<ConnectionActionsValue | null>(null);

export const useConnectionActions = () => useContext(ConnectionActionsContext);

const statusSignature = (snapshot: CoreStatusSnapshot): string => {
  if (snapshot.unavailable) return "unavailable";
  if (!snapshot.status) return "unknown";
  const status = snapshot.status;
  return [
    status.state,
    status.profile ?? "",
    status.generation,
    status.reconnect_pending ? "reconnecting" : "",
    status.profile_switch_guard ? "guarded" : "",
  ].join("|");
};

/**
 * Guarded quick connect/disconnect backed by the same core status store and guard rules
 * as the Connection screen. Unmountable direct actions fall back to explicit navigation.
 */
export const ConnectionActionsProvider = ({
  store,
  onStatusSnapshot,
  requestedProfile,
  navigationKey,
  children,
}: {
  store: CoreStatusStore;
  onStatusSnapshot?: (snapshot: CoreStatusSnapshot) => void;
  requestedProfile?: { name: string; nonce: number } | null;
  navigationKey?: string;
  children: ReactNode;
}) => {
  const directory = useProfilesDirectory();
  const [busyAction, setBusyAction] = useState<BusyAction>(null);
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [blockedReason, setBlockedReason] = useState<string | null>(null);
  const busyRef = useRef(false);
  const confirmingRef = useRef(false);
  confirmingRef.current = confirmingDisconnect;
  const lastStatusKeyRef = useRef(statusSignature(store.getSnapshot()));
  const directoryRef = useRef(directory);
  directoryRef.current = directory;
  const requestedProfileRef = useRef(requestedProfile);
  requestedProfileRef.current = requestedProfile;
  const onStatusSnapshotRef = useRef(onStatusSnapshot);
  onStatusSnapshotRef.current = onStatusSnapshot;

  const publish = useCallback((snapshot: CoreStatusSnapshot) => {
    store.setSnapshot(snapshot);
    onStatusSnapshotRef.current?.(snapshot);
  }, [store]);

  useEffect(() => store.subscribe(() => {
    const next = statusSignature(store.getSnapshot());
    if (next === lastStatusKeyRef.current) return;
    lastStatusKeyRef.current = next;
    setError(null);
    setBlockedReason(null);
    setConfirmingDisconnect(false);
  }), [store]);

  useEffect(() => {
    setError(null);
    setBlockedReason(null);
  }, [navigationKey]);

  const refreshAfterFailure = useCallback(async (message: string) => {
    try {
      const latest = await statusApi.status();
      publish({ status: latest, unavailable: false });
    } catch {
      publish({ status: null, unavailable: true });
    }
    setError(message);
  }, [publish]);

  const runDisconnect = useCallback(async (force: boolean) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusyAction("down");
    setError(null);
    setBlockedReason(null);
    try {
      const next = await statusApi.down(force);
      publish({ status: next, unavailable: false });
    } catch (failure) {
      await refreshAfterFailure(describeFailure(failure));
    } finally {
      busyRef.current = false;
      setBusyAction(null);
    }
  }, [publish, refreshAfterFailure]);

  const toggleConnection = useCallback(async () => {
    if (busyRef.current || confirmingRef.current) return;
    const snapshot = store.getSnapshot();
    const status = snapshot.status;
    if (snapshot.unavailable || !status || status.state === "stopping") return;
    setError(null);
    setBlockedReason(null);
    if (status.state === "active") {
      busyRef.current = true;
      setBusyAction("down");
      try {
        let proxy: ProxyStatusResponse;
        try {
          proxy = await statusApi.proxy();
        } catch {
          await refreshAfterFailure("Could not confirm system proxy state. Open Connection to disconnect safely.");
          return;
        }
        if (proxyUsesOsProxy(proxy)) {
          busyRef.current = false;
          setBusyAction(null);
          setConfirmingDisconnect(true);
          return;
        }
        const next = await statusApi.down(false);
        publish({ status: next, unavailable: false });
      } catch (failure) {
        await refreshAfterFailure(describeFailure(failure));
      } finally {
        busyRef.current = false;
        setBusyAction(null);
      }
      return;
    }
    if (status.state === "starting") {
      await runDisconnect(true);
      return;
    }
    if (status.state === "error" && status.reconnect_pending === true) {
      await runDisconnect(false);
      return;
    }
    if (status.state !== "idle" && status.state !== "error") return;
    if (status.profile_switch_guard === true) return;
    busyRef.current = true;
    setBusyAction("up");
    try {
      const currentDirectory = directoryRef.current;
      if (!currentDirectory) {
        setBlockedReason("Profile list is unavailable. Open Connection to choose a profile.");
        return;
      }
      const directorySnapshot = await currentDirectory.refresh();
      const platform = currentPlatform();
      const [settingsResponse, capabilityResponse, native] = await Promise.all([
        settingsApi.get(),
        settingsApi.capabilities(),
        platform === "macos"
          ? nativeExtensionStatus().catch(() => null)
          : Promise.resolve(null),
      ]);
      const resolution = resolveQuickConnect({
        status,
        profiles: directorySnapshot.profiles,
        mode: settingsResponse.settings.connection.mode,
        capabilities: capabilityResponse.capabilities,
        nativeStatus: native,
        requestedProfile: requestedProfileRef.current,
        platform,
      });
      if (!resolution.ok) {
        if (resolution.reason) setBlockedReason(resolution.reason);
        return;
      }
      const next = await statusApi.up(resolution.profile);
      publish({ status: next, unavailable: false });
    } catch (failure) {
      await refreshAfterFailure(describeFailure(failure));
    } finally {
      busyRef.current = false;
      setBusyAction(null);
    }
  }, [publish, refreshAfterFailure, runDisconnect, store]);

  const confirmDisconnect = useCallback(async () => {
    if (!confirmingDisconnect) return;
    setConfirmingDisconnect(false);
    await runDisconnect(true);
  }, [confirmingDisconnect, runDisconnect]);

  const cancelDisconnect = useCallback(() => setConfirmingDisconnect(false), []);

  const value = useMemo<ConnectionActionsValue>(() => ({
    busyAction,
    confirmingDisconnect,
    error,
    blockedReason,
    toggleConnection,
    confirmDisconnect,
    cancelDisconnect,
  }), [
    busyAction,
    confirmingDisconnect,
    error,
    blockedReason,
    toggleConnection,
    confirmDisconnect,
    cancelDisconnect,
  ]);

  return (
    <ConnectionActionsContext.Provider value={value}>
      {children}
      <Dialog
        open={confirmingDisconnect}
        title="Disconnect while system proxy is active?"
        onClose={cancelDisconnect}
        footer={<DialogActions
          dismiss={<Button onClick={cancelDisconnect}>Stay connected</Button>}
          actions={<Button variant="danger" onClick={() => void confirmDisconnect()}>Disconnect and restore proxy</Button>}
        />}
      >
        <p>
          Disconnecting tears down the tunnel and restores the system proxy settings captured
          before connecting. Traffic stops flowing until you reconnect.
        </p>
      </Dialog>
    </ConnectionActionsContext.Provider>
  );
};
