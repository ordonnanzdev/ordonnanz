import fixture from "./bridge-contract.json";
import type {
  ApplyResponse,
  BridgeCommand,
  BridgeError,
  BridgeResponse,
  DnsFlushResponse,
  DnsStatusResponse,
  EventEntry,
  LogEntry,
  ProbeResponse,
  ProfileView,
  RouteResolveResponse,
  RoutingLogEntry,
  StatusResponse,
} from "./types";

export { BRIDGE_CONTRACT } from "./contract";

interface TauriInternals {
  invoke: <T>(command: string, args?: Record<string, unknown>) => Promise<T>;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: TauriInternals;
    isTauri?: boolean;
  }
}

export class BridgeInvokeError extends Error {
  readonly detail: BridgeError;

  constructor(detail: BridgeError) {
    super(`${detail.code}: ${detail.message}`);
    this.name = "BridgeInvokeError";
    this.detail = detail;
  }
}

export const normalizeBridgeError = (input: unknown): BridgeError => {
  if (input && typeof input === "object" && "code" in input && "message" in input) {
    const candidate = input as Partial<BridgeError>;
    return {
      code: typeof candidate.code === "string" ? candidate.code : "EPROTOCOL",
      message: typeof candidate.message === "string" ? candidate.message : "bridge request failed",
      hint: typeof candidate.hint === "string" ? candidate.hint : null,
      exit: typeof candidate.exit === "number" ? candidate.exit : 1,
      kind: typeof candidate.kind === "string" ? candidate.kind : "protocol",
    };
  }
  return {
    code: "EPROTOCOL",
    message: input instanceof Error ? input.message : "bridge request failed",
    hint: null,
    exit: 1,
    kind: "protocol",
  };
};

const invokeHost = async <T>(command: string, args?: Record<string, unknown>): Promise<T> => {
  const host = typeof window === "undefined" ? undefined : window.__TAURI_INTERNALS__;
  if (!host?.invoke) {
    throw new BridgeInvokeError({
      ...(fixture.error as BridgeError),
      code: "EUNAVAILABLE",
      message: "the ordonnanz desktop host is not connected (open this screen in the desktop app)",
      kind: "unavailable",
      exit: 69,
    });
  }
  try {
    return await host.invoke<T>(command, args);
  } catch (error) {
    throw new BridgeInvokeError(normalizeBridgeError(error));
  }
};

export const executeBridge = (command: BridgeCommand): Promise<BridgeResponse> =>
  invokeHost<BridgeResponse>("bridge_execute", { command });

export const daemonRequest = async <T>(
  method: "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | string,
  path: string,
  body?: unknown,
): Promise<T> => {
  const response = await executeBridge({
    command: "daemon",
    method,
    path,
    ...(body === undefined ? {} : { body }),
  });
  if (response.kind !== "daemon") {
    throw new BridgeInvokeError({
      code: "EPROTOCOL",
      message: "unexpected bridge response kind",
      hint: null,
      exit: 1,
      kind: "protocol",
    });
  }
  return response.data as T;
};

export const connectionNotifications = (enabled: boolean): Promise<string[]> =>
  invokeHost("connection_notifications", { enabled });

export const openDocumentation = (): Promise<void> => invokeHost("open_documentation");

export const daemonStatus = (): Promise<StatusResponse> => invokeHost("daemon_status");

export type ReleaseCheck =
  | { status: "unconfigured" | "disabled" | "up_to_date" }
  | { status: "available"; version: string; notes: string; offer_id: string };

export const checkForUpdate = (automatic: boolean): Promise<ReleaseCheck> =>
  invokeHost("check_for_update", { automatic });

export const stageUpdate = (offerId: string): Promise<{ version: string; bytes: number }> =>
  invokeHost("stage_update", { offerId });

export const installUpdate = (offerId: string): Promise<void> =>
  invokeHost("install_update", { offerId });

export const saveUpdateInstaller = (offerId: string): Promise<string> =>
  invokeHost("save_update_installer", { offerId });

export interface CoreUpdateStatus {
  app_version: string;
  bundled_version: string | null;
  bundled_bytes: number | null;
  running_version: string | null;
  running_bytes: number | null;
  core_running: boolean;
  running_core_stale: boolean;
  running_core_managed: boolean;
  installed_core_present: boolean;
  installed_version: string | null;
  installed_bytes: number | null;
  installed_core_stale: boolean;
  update_available: boolean;
  can_apply: boolean;
  detail: string | null;
}

export interface CoreUpdateOutcome {
  updated: boolean;
  live_updated: boolean;
  was_connected: boolean;
  reconnected: boolean;
  installed_core_updated: boolean;
  reconnect_error: string | null;
}

export const coreUpdateStatus = (): Promise<CoreUpdateStatus> =>
  invokeHost("core_update_status");

export const coreUpdateApply = (): Promise<CoreUpdateOutcome> =>
  invokeHost("core_update_apply");

export const saveLogExport = (scope: "logs" | "routing" | "events" | "all" | "diagnostics", format: "txt" | "csv" | "json", content: string): Promise<string> =>
  invokeHost("save_log_export", { scope, format, content });
export const daemonUp = (profile?: string | null): Promise<StatusResponse> =>
  invokeHost("daemon_up", { profile: profile ?? null });
export const daemonRecover = (): Promise<StatusResponse> => invokeHost("daemon_recover");
export const daemonDown = (force = false): Promise<StatusResponse> =>
  invokeHost("daemon_down", { force });
export const daemonApply = (config: unknown, dryRun = false): Promise<ApplyResponse> =>
  invokeHost("daemon_apply", { config, dryRun });
export const daemonProfiles = (): Promise<ProfileView[]> => invokeHost("daemon_profiles");
export const daemonResolveRoute = (
  target: string,
  network: string,
  port: number,
): Promise<RouteResolveResponse> =>
  invokeHost("daemon_resolve_route", { target, network, port });
export const daemonDnsStatus = (): Promise<DnsStatusResponse> => invokeHost("daemon_dns_status");
export const daemonDnsFlush = (): Promise<DnsFlushResponse> => invokeHost("daemon_dns_flush");
export const daemonProbe = (timeoutSecs?: number | null): Promise<ProbeResponse> =>
  invokeHost("daemon_probe", { timeoutSecs: timeoutSecs ?? null });
export const daemonLogs = (follow = false, since?: number | null): Promise<LogEntry[]> =>
  invokeHost("daemon_logs", { follow, since: since ?? null });
export const daemonRoutingLogs = (since?: number | null): Promise<RoutingLogEntry[]> =>
  invokeHost("daemon_routing_logs", { since: since ?? null });
export const daemonEvents = (): Promise<EventEntry[]> => invokeHost("daemon_events");

/** Poll the daemon event endpoint as a bounded adapter until UI-08 streaming lands. */
export const subscribeEvents = (
  onEvents: (events: EventEntry[]) => void,
  intervalMs = 1000,
): (() => void) => {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const tick = async () => {
    if (stopped) return;
    try {
      const events = await daemonEvents();
      if (!stopped) onEvents(events);
    } catch {
      // A disconnected daemon keeps the UI in its error state; retry on the next tick.
    }
    if (!stopped) timer = setTimeout(tick, intervalMs);
  };
  void tick();
  return () => {
    stopped = true;
    if (timer) clearTimeout(timer);
  };
};

export interface NativeExtensionStatus {
  code: number;
  state: string;
  message: string;
}

export interface WindowsHelperStatus {
  state: "running" | "stopped" | "missing" | "unsupported" | string;
  message: string;
}

export const windowsHelperStatus = (): Promise<WindowsHelperStatus> =>
  invokeHost("windows_helper_status");
export const windowsHelperInstall = (): Promise<string> =>
  invokeHost("windows_helper_install");
export const windowsHelperStart = (): Promise<string> =>
  invokeHost("windows_helper_start");

export const nativeExtensionStatus = (): Promise<NativeExtensionStatus> =>
  invokeHost("native_extension_status");
export const nativeRemoveScopedIpv6Route = (interfaceName: string, gateway: string): Promise<void> =>
  invokeHost("native_remove_scoped_ipv6_route", { interface: interfaceName, gateway });

export const nativeOpenSystemSettings = (): Promise<void> =>
  invokeHost("native_open_system_settings");
export const nativeInstallTunHelper = (): Promise<string> =>
  invokeHost("native_install_tun_helper");
export const previousMacVersion = (remove: boolean): Promise<boolean> =>
  invokeHost("previous_mac_version", { remove });
export const nativeRequestLocalNetworkPermission = (): Promise<void> =>
  invokeHost("native_request_local_network_permission");
export const nativeOpenLocalNetworkSettings = (): Promise<void> =>
  invokeHost("native_open_local_network_settings");
export interface SigningIdentity {
  id: string;
  label: string;
}
export interface SignBuildRequest {
  identity: string;
  app_profile: string;
  extension_profile: string;
}
export interface SignBuildResult {
  message: string;
}
export interface SigningSetup {
  identities: SigningIdentity[];
  app_profiles: string[];
  extension_profiles: string[];
}
export const nativeSigningIdentities = (): Promise<SigningIdentity[]> =>
  invokeHost("native_signing_identities");
export const nativeSigningSetup = (): Promise<SigningSetup> =>
  invokeHost("native_signing_setup");
export type SigningHelperTarget = "identifiers" | "profiles" | "xcode" | "profiles_folder";
export const nativeOpenSigningTarget = (target: SigningHelperTarget): Promise<void> =>
  invokeHost("native_open_signing_target", { target });
export const nativePickProvisioningProfile = (prompt: string): Promise<string | null> =>
  invokeHost("native_pick_provisioning_profile", { prompt });
export const nativeChooseWidgetIcon = (): Promise<boolean> =>
  invokeHost("native_choose_widget_icon");
export const nativeSignAndRelaunch = (request: SignBuildRequest): Promise<SignBuildResult> =>
  invokeHost("native_sign_and_relaunch", { request });
export const nativeExtensionActivate = (): Promise<NativeExtensionStatus> =>
  invokeHost("native_extension_activate");
export const nativeExtensionDeactivate = (): Promise<NativeExtensionStatus> =>
  invokeHost("native_extension_deactivate");
export const nativeProfileInstall = (profile: string, wifiOnDemand = false): Promise<void> =>
  invokeHost("native_profile_install", { profile, wifiOnDemand });
export const nativeProfileRemove = (profile?: string | null): Promise<void> =>
  invokeHost("native_profile_remove", { profile: profile ?? null });

export interface CoreBinaryStatus {
  name: string;
  installed: boolean;
  path: string;
}

export interface CorePathTarget {
  id: string;
  label: string;
  file: string;
  configured: boolean;
  can_remove?: boolean;
}

export interface CoreInstallStatus {
  platform: string;
  binaries_dir: string;
  man_dir: string;
  docs_dir: string;
  binaries: CoreBinaryStatus[];
  missing_binaries: string[];
  installed: boolean;
  man_pages_installed: boolean;
  docs_installed: boolean;
  man_pages: string[];
  doc_count: number;
  path_entry: string;
  path_configured: boolean;
  path_targets: CorePathTarget[];
  source_dir: string | null;
  source_missing: string[];
  can_install: boolean;
  can_uninstall?: boolean;
}

export const coreInstallStatus = (): Promise<CoreInstallStatus> =>
  invokeHost("core_install_status");
export const coreInstall = (): Promise<CoreInstallStatus> =>
  invokeHost("core_install_core");
export const coreUninstall = (): Promise<CoreInstallStatus> =>
  invokeHost("core_uninstall_core");
export const coreConfigurePath = (shell?: string | null): Promise<CoreInstallStatus> =>
  invokeHost("core_configure_path", { shell: shell ?? null });

export const coreRemovePath = (shell: string): Promise<CoreInstallStatus> =>
  invokeHost("core_remove_path", { shell });
