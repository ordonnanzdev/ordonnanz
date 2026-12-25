export type TipTone = "info" | "warning";

import { currentPlatform, type DesktopPlatform } from "./platform";

export interface TipDefinition {
  id: string;
  mode?: string;
  title: string;
  body: string;
  compactBody: string;
  tone: TipTone;
  /** Optional discovery tip; critical mode guidance is never optional. */
  optional?: boolean;
}

export interface TipPageGroup {
  id: string;
  label: string;
  tips: TipDefinition[];
}

export const CONNECTION_MODE_TIPS: Record<string, TipDefinition> = {
  tun: {
    id: "connection:tun",
    mode: "tun",
    tone: "info",
    title: "TUN only mode",
    body: "All device traffic is captured by the TUN interface. No local mixed proxy listener is started and OS proxy settings stay untouched, so apps cannot use a manual proxy fallback in this mode.",
    compactBody: "Tunnels device traffic without a local proxy.",
  },
  "tun+system-proxy": {
    id: "connection:tun+system-proxy",
    mode: "tun+system-proxy",
    tone: "warning",
    title: "TUN and system proxy are both active",
    body: "Apps that honor the OS system proxy use the local mixed proxy while other traffic enters TUN. This can route the same app through two layers; switch to a single capture layer if you see duplicate proxying or unexpected errors.",
    compactBody: "If apps are proxied twice, switch to TUN only or System proxy only.",
  },
  "tun+local-proxy": {
    id: "connection:tun+local-proxy",
    mode: "tun+local-proxy",
    tone: "warning",
    title: "TUN and local proxy are both enabled",
    body: "TUN captures device traffic and the local mixed listener stays available for apps you configure manually. Do not also enable the OS system proxy, or browsers may loop through the proxy twice.",
    compactBody: "Keep the OS system proxy off to avoid proxy loops.",
  },
  optimizer: {
    id: "connection:optimizer",
    mode: "optimizer",
    tone: "info",
    title: "Optimizer only (no VPN)",
    body: "All traffic leaves directly without a VPN profile or server. The helper still captures packets for priority scheduling, and the local DNS pipeline optimizes direct resolvers; no proxy is started and no VPN outbound is dialed.",
    compactBody: "Traffic goes directly to its destination without a VPN.",
  },
  native: {
    id: "connection:native",
    mode: "native",
    tone: "warning",
    title: "Native macOS VPN profile (TUN)",
    body: "Uses a macOS Network Extension for a full-device VPN profile. Complete Network Extension setup on the Permissions page first; macOS must approve the extension under General > Login Items & Extensions > Extensions > Network Extensions before this mode is enabled.",
    compactBody: "Complete Network Extension setup on the Permissions page.",
  },
  "system-proxy": {
    id: "connection:system-proxy",
    mode: "system-proxy",
    tone: "info",
    title: "System proxy only",
    body: "Starts the local mixed proxy and applies OS system-proxy settings; disconnect restores the captured OS proxy state. TUN is not started in this mode.",
    compactBody: "Uses the OS system proxy. Disconnect restores your previous proxy settings.",
  },
  "local-proxy": {
    id: "connection:local-proxy",
    mode: "local-proxy",
    tone: "info",
    title: "Local proxy only",
    body: "Starts the local mixed HTTP/SOCKS5 listener without changing OS proxy settings or starting TUN. Configure apps manually to use the listener address and port.",
    compactBody: "Configure each app to use the local proxy address and port.",
  },
};

export const tipForMode = (
  mode: string,
  platform: DesktopPlatform = currentPlatform(),
): TipDefinition | undefined => {
  if (mode === "native" && platform !== "macos") return undefined;
  return CONNECTION_MODE_TIPS[mode];
};

export const FEATURE_DISCOVERY_TIPS: Record<string, TipDefinition> = {
  "connection:session-details": {
    id: "connection:session-details",
    tone: "info",
    optional: true,
    title: "Session details",
    compactBody: "Keep security, traffic and lifetime totals visible while you check a connection.",
    body: "Session details shows the live security negotiation, session and lifetime traffic totals, active connection count and runtime generation for this connection. Open or hide it from Details in the header.",
  },
  "profiles:import-profile": {
    id: "profiles:import-profile",
    tone: "info",
    optional: true,
    title: "Import a profile",
    compactBody: "Add a share link, config file, subscription or profile from another VPN app.",
    body: "Import profile accepts ordonnanz share links, JSONC configuration files, subscription URLs and profiles copied from other VPN apps. Nothing connects until you choose Connect.",
  },
  "optimizer:priority": {
    id: "optimizer:priority",
    tone: "info",
    optional: true,
    title: "Optimizer",
    compactBody: "Prioritize supported games and apps without changing your profile.",
    body: "Optimizer can favor games, calls and streaming startup when TUN is active. Review the traffic preset and enable priority only when you want it; no networking feature is enabled by this tip.",
  },
  "network-testing:overview": {
    id: "network-testing:overview",
    tone: "info",
    optional: true,
    title: "Network Testing",
    compactBody: "Check URL response, DNS, latency and speed through the active connection.",
    body: "Network Testing runs URL, latency, DNS, TCP/UDP speed and service checks through the active tunnel. Route trace explains how a destination is routed without sending traffic.",
  },
  "settings:view-preferences": {
    id: "settings:view-preferences",
    tone: "info",
    optional: true,
    title: "View preferences",
    compactBody: "Switch Compact or Detailed, adjust density, font size and reduced motion in Settings.",
    body: "Settings → Appearance lets you change the desktop layout, theme, density, font size, font family and reduced motion. These preferences only change how the app looks and never alter connection, routing or security settings by themselves.",
  },
};

export const TIP_PAGES: TipPageGroup[] = [
  {
    id: "connection",
    label: "Connection",
    tips: [
      ...Object.values(CONNECTION_MODE_TIPS),
      FEATURE_DISCOVERY_TIPS["connection:session-details"],
    ],
  },
  {
    id: "profiles",
    label: "Profiles",
    tips: [FEATURE_DISCOVERY_TIPS["profiles:import-profile"]],
  },
  {
    id: "optimizer",
    label: "Optimizer",
    tips: [FEATURE_DISCOVERY_TIPS["optimizer:priority"]],
  },
  {
    id: "network-testing",
    label: "Network Testing",
    tips: [FEATURE_DISCOVERY_TIPS["network-testing:overview"]],
  },
  {
    id: "settings",
    label: "Settings",
    tips: [FEATURE_DISCOVERY_TIPS["settings:view-preferences"]],
  },
];

/** Tip pages with platform-specific tips removed on other operating systems. */
export const tipPagesForPlatform = (
  platform: DesktopPlatform = currentPlatform(),
): TipPageGroup[] =>
  TIP_PAGES.map((page) => ({
    ...page,
    tips: page.tips.filter((tip) => platform === "macos" || tip.mode !== "native"),
  }));

export const DISMISSED_TIPS_KEY = "ordonnanz.desktop.dismissedTips";
export const TIPS_CHANGED_EVENT = "ordonnanz:tips-changed";
const sessionDismissedTips = new Set<string>();

const notifyTipsChanged = () => {
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    window.dispatchEvent(new Event(TIPS_CHANGED_EVENT));
  }
};

export interface TipStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

const browserStorage = (): TipStorage | null => {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
};

export const parseDismissedTips = (raw: string | null): string[] => {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return [...new Set(parsed.filter((item): item is string => typeof item === "string"))];
  } catch {
    return [];
  }
};

export const readDismissedTips = (storage?: TipStorage | null): string[] => {
  const target = storage === undefined ? browserStorage() : storage;
  if (!target) return [];
  try {
    return parseDismissedTips(target.getItem(DISMISSED_TIPS_KEY));
  } catch {
    return [];
  }
};

export const writeDismissedTips = (
  tips: string[],
  storage?: TipStorage | null,
): void => {
  const target = storage === undefined ? browserStorage() : storage;
  if (target) {
    try {
      target.setItem(DISMISSED_TIPS_KEY, JSON.stringify([...new Set(tips)]));
    } catch {
      // Storage can be unavailable or full; the in-memory state still applies for this screen.
    }
  }
  notifyTipsChanged();
};

export const dismissTip = (
  current: string[],
  tipId: string,
  storage?: TipStorage | null,
): string[] => {
  const next = [...new Set([...current, tipId])];
  writeDismissedTips(next, storage);
  return next;
};

/** Hide an optional discovery tip until the next app session. */
export const dismissTipForSession = (tipId: string): void => {
  sessionDismissedTips.add(tipId);
  notifyTipsChanged();
};

export const readSessionDismissedTips = (): string[] => [...sessionDismissedTips];

export const resetSessionDismissedTips = (): void => {
  sessionDismissedTips.clear();
  notifyTipsChanged();
};

/** Reveal one dismissed tip again without changing other dismissed tips. */
export const resetTip = (
  current: string[],
  tipId: string,
  storage?: TipStorage | null,
): string[] => {
  sessionDismissedTips.delete(tipId);
  const next = current.filter((tip) => tip !== tipId);
  writeDismissedTips(next, storage);
  return next;
};

export const resetPageTips = (
  current: string[],
  pageId: string,
  storage?: TipStorage | null,
): string[] => {
  const prefix = `${pageId}:`;
  for (const tipId of [...sessionDismissedTips]) {
    if (tipId.startsWith(prefix)) sessionDismissedTips.delete(tipId);
  }
  const next = current.filter((tip) => !tip.startsWith(prefix));
  writeDismissedTips(next, storage);
  return next;
};
