export type TipTone = "info" | "warning";

import { currentPlatform, type DesktopPlatform } from "./platform";

export interface TipDefinition {
  id: string;
  mode?: string;
  title: string;
  body: string;
  tone: TipTone;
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
  },
  "tun+system-proxy": {
    id: "connection:tun+system-proxy",
    mode: "tun+system-proxy",
    tone: "warning",
    title: "TUN and system proxy are both active",
    body: "Apps that honor the OS system proxy use the local mixed proxy while other traffic enters TUN. This can route the same app through two layers; switch to a single capture layer if you see duplicate proxying or unexpected errors.",
  },
  "tun+local-proxy": {
    id: "connection:tun+local-proxy",
    mode: "tun+local-proxy",
    tone: "warning",
    title: "TUN and local proxy are both enabled",
    body: "TUN captures device traffic and the local mixed listener stays available for apps you configure manually. Do not also enable the OS system proxy, or browsers may loop through the proxy twice.",
  },
  optimizer: {
    id: "connection:optimizer",
    mode: "optimizer",
    tone: "info",
    title: "Optimizer only (no VPN)",
    body: "All traffic leaves directly without a VPN profile or server. The helper still captures packets for priority scheduling, and the local DNS pipeline optimizes direct resolvers; no proxy is started and no VPN outbound is dialed.",
  },
  native: {
    id: "connection:native",
    mode: "native",
    tone: "warning",
    title: "Native macOS VPN profile (TUN)",
    body: "Uses a macOS Network Extension for a full-device VPN profile. Complete Network Extension setup on the Permissions page first; macOS must approve the extension under General > Login Items & Extensions > Extensions > Network Extensions before this mode is enabled.",
  },
  "system-proxy": {
    id: "connection:system-proxy",
    mode: "system-proxy",
    tone: "info",
    title: "System proxy only",
    body: "Starts the local mixed proxy and applies OS system-proxy settings; disconnect restores the captured OS proxy state. TUN is not started in this mode.",
  },
  "local-proxy": {
    id: "connection:local-proxy",
    mode: "local-proxy",
    tone: "info",
    title: "Local proxy only",
    body: "Starts the local mixed HTTP/SOCKS5 listener without changing OS proxy settings or starting TUN. Configure apps manually to use the listener address and port.",
  },
};

export const tipForMode = (
  mode: string,
  platform: DesktopPlatform = currentPlatform(),
): TipDefinition | undefined => {
  if (mode === "native" && platform !== "macos") return undefined;
  return CONNECTION_MODE_TIPS[mode];
};

export const TIP_PAGES: TipPageGroup[] = [
  {
    id: "connection",
    label: "Connection",
    tips: Object.values(CONNECTION_MODE_TIPS),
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
  if (!target) return;
  try {
    target.setItem(DISMISSED_TIPS_KEY, JSON.stringify([...new Set(tips)]));
  } catch {
    // Storage can be unavailable or full; the in-memory state still applies for this screen.
  }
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

export const resetPageTips = (
  current: string[],
  pageId: string,
  storage?: TipStorage | null,
): string[] => {
  const prefix = `${pageId}:`;
  const next = current.filter((tip) => !tip.startsWith(prefix));
  writeDismissedTips(next, storage);
  return next;
};
