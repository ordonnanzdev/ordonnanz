import type { CapabilityView } from "./daemonApi";
import type { NativeExtensionStatus } from "./bridge/client";
import { currentPlatform, type DesktopPlatform } from "./platform";

export interface ConnectionModeOption {
  id: string;
  label: string;
  description: string;
  usesTun: boolean;
  usesLocalProxy: boolean;
  usesOsProxy: boolean;
}

export const CONNECTION_MODE_OPTIONS: ConnectionModeOption[] = [
  {
    id: "tun",
    label: "TUN only",
    description: "Full-device tunnel capture; no local mixed proxy listener and no OS proxy changes.",
    usesTun: true,
    usesLocalProxy: false,
    usesOsProxy: false,
  },
  {
    id: "tun+system-proxy",
    label: "TUN + system proxy",
    description: "Start both TUN capture and the local mixed proxy, and apply OS system-proxy settings.",
    usesTun: true,
    usesLocalProxy: true,
    usesOsProxy: true,
  },
  {
    id: "tun+local-proxy",
    label: "TUN + local proxy",
    description: "Start TUN capture and keep the local mixed listener for apps you configure manually.",
    usesTun: true,
    usesLocalProxy: true,
    usesOsProxy: false,
  },
  {
    id: "optimizer",
    label: "Optimizer only",
    description:
      "No VPN profile or server: every flow routes directly while device-wide DNS optimization and packet priority stay active.",
    usesTun: true,
    usesLocalProxy: false,
    usesOsProxy: false,
  },
  {
    id: "native",
    label: "Native macOS VPN profile (TUN)",
    description:
      "Full-device native macOS Network Extension profile; requires the signed system extension and profile setup on the Permissions page.",
    usesTun: true,
    usesLocalProxy: false,
    usesOsProxy: false,
  },
  {
    id: "system-proxy",
    label: "System proxy (proxy only)",
    description: "Start the local mixed proxy and apply OS system-proxy settings; TUN is not started.",
    usesTun: false,
    usesLocalProxy: true,
    usesOsProxy: true,
  },
  {
    id: "local-proxy",
    label: "Local proxy only",
    description: "Start only the local mixed HTTP/SOCKS5 listener; leave OS proxy settings and TUN untouched.",
    usesTun: false,
    usesLocalProxy: true,
    usesOsProxy: false,
  },
];

/** Connection modes offered on the current platform; native macOS mode is omitted elsewhere. */
export const connectionModeOptionsForPlatform = (
  platform: DesktopPlatform = currentPlatform(),
): ConnectionModeOption[] =>
  CONNECTION_MODE_OPTIONS.filter((option) => platform === "macos" || option.id !== "native");

/** Fall back to TUN when a saved native macOS mode is opened on another platform. */
export const connectionModeForPlatform = (
  id: string,
  platform: DesktopPlatform = currentPlatform(),
): string => (id === "native" && platform !== "macos" ? "tun" : id);

export const connectionModeOption = (id: string): ConnectionModeOption =>
  CONNECTION_MODE_OPTIONS.find((option) => option.id === id) ?? {
    id,
    label: id || "Unknown mode",
    description: "Unknown connection mode.",
    usesTun: false,
    usesLocalProxy: false,
    usesOsProxy: false,
  };

export const connectionModeLabel = (id: string): string => connectionModeOption(id).label;

/** Whether the native macOS VPN mode may be selected for the current host state. */
export const nativeMacSetupReady = (
  isMac: boolean,
  status: NativeExtensionStatus | null,
): boolean => !isMac || status?.state === "activated";

/** Plain-language reason the native macOS VPN mode is disabled until setup completes. */
export const nativeMacSetupIssue = (
  isMac: boolean,
  status: NativeExtensionStatus | null,
): string | null => {
  if (!isMac) return null;
  if (status === null) return "Checking native macOS VPN setup status…";
  if (status.state === "activated") return null;
  if (status.state === "needs_approval") {
    return "Approve ordonnanz in System Settings > General > Login Items & Extensions > Extensions > Network Extensions, then return here.";
  }
  if (status.state === "failed") {
    return status.message || "Network Extension setup is unavailable in this build.";
  }
  return "Network Extension setup is not complete yet. Open Permissions, run the native macOS VPN setup first, then return here.";
};

export interface ModeDecision {
  id: string;
  offered: boolean;
  selectable: boolean;
  issue: string | null;
  alternatives: string[];
}

/**
 * Combined platform, capability and native-extension decision for one connection mode.
 * Platform-only modes are never offered on another OS; unavailable modes keep an explicit
 * reason and list supported alternatives without silently switching the selected mode.
 */
export const connectionModeDecision = (
  id: string,
  platform: DesktopPlatform = currentPlatform(),
  capabilities: CapabilityView[],
  nativeStatus: NativeExtensionStatus | null = null,
): ModeDecision => {
  const options = connectionModeOptionsForPlatform(platform);
  const alternatives = options
    .filter((option) => option.id !== id && connectionModeCapabilityIssue(option.id, capabilities) === null)
    .map((option) => option.id);
  if (!options.some((option) => option.id === id)) {
    return {
      id,
      offered: false,
      selectable: false,
      issue:
        id === "native"
          ? "Native macOS VPN is only available on macOS."
          : "This connection mode is not offered on this platform.",
      alternatives,
    };
  }
  const issue =
    connectionModeCapabilityIssue(id, capabilities) ??
    (platform === "macos" && id === "native"
      ? nativeMacSetupIssue(true, nativeStatus)
      : null);
  return { id, offered: true, selectable: issue === null, issue, alternatives };
};

export const modeCapabilityProblemSuffix = "is unavailable in this daemon session.";

export const connectionModeCapabilityIssue = (
  id: string,
  capabilities: CapabilityView[],
): string | null => {
  const option = connectionModeOption(id);
  if (option.id === "optimizer") {
    const optimizer = capabilities.find((capability) => capability.key === "connection.optimizer");
    if (optimizer && !optimizer.supported) {
      return `Optimizer only ${modeCapabilityProblemSuffix} ${optimizer.detail}`;
    }
    if (!optimizer) {
      const tun = capabilities.find((capability) => capability.key === "connection.tun");
      if (tun && !tun.supported) {
        return `Optimizer only ${modeCapabilityProblemSuffix} ${tun.detail}`;
      }
    }
  }
  if (option.id === "native") {
    const nativeVpn = capabilities.find((capability) => capability.key === "connection.native_vpn");
    if (!nativeVpn) {
      return "The core has not confirmed native VPN support. Check that the desktop core is running.";
    }
    if (!nativeVpn.supported) {
      return `Native macOS VPN ${modeCapabilityProblemSuffix} ${nativeVpn.detail}`;
    }
    return null;
  }
  if (option.usesTun) {
    const tun = capabilities.find((capability) => capability.key === "connection.tun");
    if (tun && !tun.supported) {
      return `TUN ${modeCapabilityProblemSuffix} ${tun.detail}`;
    }
  }
  if (option.usesOsProxy) {
    const systemProxy = capabilities.find((capability) => capability.key === "connection.system_proxy");
    if (systemProxy && !systemProxy.supported) {
      return `System proxy ${modeCapabilityProblemSuffix} ${systemProxy.detail}`;
    }
  }
  return null;
};
