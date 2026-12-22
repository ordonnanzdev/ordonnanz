import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export type Locale = "en";
export type Direction = "ltr" | "rtl";
export type DirectionPreference = "auto" | Direction;

const EN: Record<string, string> = {
  "app.desktopClient": "Desktop client",
  "app.ordonnanz": "ordonnanz",
  "nav.connection": "Connection",
  "nav.profiles": "Profiles",
  "nav.profileEditor": "Profile editor",
  "nav.subscriptions": "Subscriptions",
  "nav.logs": "Logs & events",
  "nav.gaming": "Optimizer",
  "nav.connections": "Connections",
  "nav.testing": "Connection tests",
  "nav.routing": "Routing",
  "nav.routeTester": "Route trace",
  "nav.dns": "DNS",
  "routing.policyTab": "Routing",
  "nav.core": "Core",
  "nav.settings": "Settings",
  "nav.onboarding": "Permissions",
  "nav.diagnostics": "Diagnostics",
  "common.refresh": "Refresh",
  "common.connect": "Connect",
  "common.disconnect": "Disconnect",
  "common.cancel": "Cancel",
  "common.save": "Save",
  "common.delete": "Delete",
  "common.add": "Add",
  "common.close": "Close",
  "common.import": "Import",
  "common.export": "Export",
  "common.apply": "Apply",
  "common.reset": "Reset",
  "common.loading": "Loading",
  "common.empty": "Nothing here yet",
  "common.error": "Something went wrong",
  "common.retry": "Retry",
  "balancers.title": "Balancer health",
  "balancers.description": "Health and latency come from probes sent through each outbound.",
  "balancers.loading": "Reading balancer health…",
  "balancers.unavailable": "Could not read balancer health from the core.",
  "balancers.idle": "Connect a profile with an outbound group to see its health.",
  "balancers.empty": "The active profile has no outbound groups.",
  "balancers.backup": "Configured backup",
  "balancers.last_member": "Last selected outbound",
  "balancers.last_fallback": "Backup selected",
  "balancers.last_unavailable": "Last connection had no eligible outbound.",
  "balancers.no_selection": "This group has yet to handle a connection.",
  "balancers.outbound": "Outbound",
  "balancers.health": "Health",
  "balancers.latency": "Latency",
  "balancers.ms": "{value} ms",
  "balancers.unmonitored": "Probes off",
  "balancers.pending": "Waiting for probe",
  "balancers.stale": "Result expired",
  "balancers.healthy": "Healthy",
  "balancers.unreachable": "Unreachable",
  "balancers.random": "Random",
  "balancers.round_robin": "Round robin",
  "balancers.least_ping": "Lowest latency",
  "balancers.least_load": "Most stable",
  "balancers.failover": "Failover",
  "connection.title": "Connection",
  "connection.idle": "Ready to connect",
  "connection.active": "Connected",
  "connection.starting": "Connecting…",
  "connection.error": "Connection failed",
  "connection.profile": "Active profile",
  "connection.mode": "Connection mode",
  "profiles.title": "Profiles",
  "profiles.groups": "Groups",
  "profiles.import": "Import profile",
  "profiles.export": "Export profile",
  "settings.title": "Settings",
  "pq.title": "Post-quantum security",
  "pq.policy": "Post-quantum key exchange",
  "pq.policyHint": "Warn keeps existing peers usable. Require blocks managed connections until hybrid key exchange succeeds. Reconnect to apply a policy change.",
  "pq.warn": "Warn",
  "pq.require": "Require",
  "pq.inherit": "Use Settings policy",
  "pq.profileHint": "This profile can require hybrid exchange. A Require policy in Settings also applies to this profile.",
  "pq.keyExchange": "Key exchange",
  "pq.authentication": "Peer authentication",
  "pq.hybrid": "Hybrid verified",
  "pq.postQuantum": "Post-quantum verified",
  "pq.classical": "Classical",
  "pq.symmetric": "Shared key",
  "pq.none": "None",
  "pq.unknown": "Unverified",
  "pq.fallback": "The peer selected classical key exchange after this app offered a hybrid option.",
  "pq.connectionTip": "This connection uses a non-hybrid path. Ask your provider for a profile with hybrid key exchange if you need that protection.",
  "pq.profileTip": "A managed outbound in this profile lacks hybrid key exchange. Require will refuse that path.",
  "pq.outboundTip": "This outbound lacks hybrid key exchange. Choose a hybrid-capable outbound if you need to use Require.",
  "pq.dismiss": "Don't show this again",
  "pq.restoreTip": "Show this tip again",
  "pq.saveError": "The security tip preference could not be saved.",
  "pq.connectionSection": "Connection",
  "pq.profileSection": "Profile editor",
  "pq.outboundSection": "Outbound editor",
  "settings.appearance": "Appearance",
  "settings.language": "Language",
  "settings.windowTray": "Window and tray",
  "settings.windowCore": "Window, tray and core",
  "settings.connection": "Connection",
  "settings.subscriptions": "Subscriptions",
  "settings.logging": "Logging",
  "settings.integrations": "Integrations",
  "settings.backup": "Backup & restore",
  "settings.themePack": "Theme pack",
  "settings.appearanceMode": "Appearance",
  "settings.accent": "Accent",
  "settings.density": "Density",
  "settings.motion": "Motion",
  "settings.transparency": "Translucent surfaces",
  "settings.fontSize": "Font size",
  "settings.fontFamily": "Font family",
  "settings.direction": "Layout direction",
  "settings.ltr": "Left to right",
  "settings.rtl": "Right to left",
  "settings.auto": "Automatic",
  "settings.linuxDesktop": "Linux desktop",
  "settings.linuxNetworkManagerCompat": "NetworkManager connectivity indicator workaround",
  "settings.linuxNetworkManagerCompatHint": "Optional alternative for GNOME/KDE. When enabled, ordonnanz temporarily pauses NetworkManager's physical-interface connectivity check while a TUN connection is active and restores the previous setting on disconnect. Linux normally works without this; turn it on only if the desktop shows a question-mark or limited-connectivity icon while connected. Takes effect on the next connection.",
  "settings.linuxNetworkManagerCompatNote": "No probe traffic is allowed outside the tunnel; firewall and DNS leak protection stay unchanged.",
  "status.idle": "idle",
  "status.active": "active",
  "status.error": "error",
  "status.cancelled": "cancelled",
  "status.unknown": "unknown",
  "permissions.linux.title": "Linux distribution setup",
  "permissions.linux.description": "Live readiness for the privileged helper, network tools, resolver, service manager and desktop proxy on Linux.",
  "permissions.linux.cap.tun": "TUN / full-device VPN",
  "permissions.linux.cap.helper": "Helper and authorization",
  "permissions.linux.cap.tools": "Network tools",
  "permissions.linux.cap.init": "Service manager and init system",
  "permissions.linux.cap.dns": "Tunneled DNS",
  "permissions.linux.cap.proxy": "System proxy",
  "permissions.linux.cap.profile": "App-managed profiles",
  "permissions.linux.helperHint": "The helper creates the TUN device, routes, firewall rules and DNS capture. The first connection may show one polkit password prompt; the helper remembers that approval for your user in /var/lib/ordonnanz-helper/authorized-uids so reconnects, app restarts and disconnects do not ask again until an administrator clears that file. DNS uses the helper's capture without extra admin prompts. Systems without polkit accept only a same-user or explicitly started root helper. If the helper is missing, install the distribution package and start the service, then retry.",
  "permissions.linux.systemdHint": "On systemd distributions (Debian/Ubuntu, Fedora, openSUSE, Arch) the daemon runs as a user service and the helper as a dedicated system service. On Alpine/OpenRC both are supervised as dedicated users and the helper uses file capabilities; Alpine ships CLI, daemon, helper, server and MCP only, without the desktop GUI.",
  "permissions.linux.proxyHint": "System-proxy mode works only in a runtime-detected GNOME (gsettings) or KDE Plasma (kioslaverc) session. On XFCE, other desktops or headless sessions it stays disabled: use Local proxy only, or set http_proxy/https_proxy/no_proxy manually.",
  "permissions.linux.profileHint": "Linux profiles are managed by ordonnanz and do not appear in GNOME/KDE NetworkManager VPN menus; no NetworkManager plugin is installed.",
  "permissions.linux.autostartHint": "Auto-start and service control stay with systemd/OpenRC; no separate GUI autostart entry is installed.",
};

export const MESSAGES: Record<Locale, Record<string, string>> = { en: EN };

export const resolveDirection = (
  _language: Locale,
  preference: DirectionPreference = "auto",
): Direction => preference === "auto" ? "ltr" : preference;

export type Translate = (
  key: string,
  values?: Record<string, string | number>,
) => string;

export const createTranslator =
  (language: Locale) =>
  (key: string, values?: Record<string, string | number>): string => {
    let text = MESSAGES[language][key] ?? MESSAGES.en[key] ?? key;
    if (values) {
      for (const [name, value] of Object.entries(values)) {
        text = text.replaceAll(`{${name}}`, String(value));
      }
    }
    return text;
  };

export const formatNumber = (value: number, _language: Locale): string =>
  new Intl.NumberFormat("en-US").format(value);

export const formatBytes = (bytes: number, _language: Locale): string => {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = Number.isFinite(bytes) ? Math.max(0, bytes) : 0;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const formatted = new Intl.NumberFormat("en-US", {
    maximumFractionDigits: unit === 0 ? 0 : 1,
  }).format(value);
  return `${formatted} ${units[unit]}`;
};

export const formatDuration = (seconds: number, _language: Locale): string => {
  const safe = Number.isFinite(seconds) ? Math.max(0, Math.floor(seconds)) : 0;
  const hours = Math.floor(safe / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const secs = safe % 60;
  const formatter = new Intl.NumberFormat("en-US");
  if (hours > 0) {
    return `${formatter.format(hours)}h ${formatter.format(minutes)}m`;
  }
  if (minutes > 0) {
    return `${formatter.format(minutes)}m ${formatter.format(secs)}s`;
  }
  return `${formatter.format(secs)}s`;
};

export interface I18nContextValue {
  language: Locale;
  direction: Direction;
  directionPreference: DirectionPreference;
  t: Translate;
  setLanguage: (language: Locale) => void;
  setDirectionPreference: (preference: DirectionPreference) => void;
  formatNumber: (value: number) => string;
  formatBytes: (bytes: number) => string;
  formatDuration: (seconds: number) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export interface I18nProviderProps {
  children: ReactNode;
  initialLanguage?: Locale;
  initialDirection?: DirectionPreference;
}

export const I18nProvider = ({
  children,
  initialLanguage = "en",
  initialDirection = "auto",
}: I18nProviderProps) => {
  const [language, setLanguage] = useState<Locale>(initialLanguage);
  const [directionPreference, setDirectionPreference] =
    useState<DirectionPreference>(initialDirection);
  const direction = resolveDirection(language, directionPreference);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = language;
      document.documentElement.dir = direction;
    }
  }, [language, direction]);

  const value = useMemo<I18nContextValue>(() => {
    const t = createTranslator(language);
    return {
      language,
      direction,
      directionPreference,
      t,
      setLanguage,
      setDirectionPreference,
      formatNumber: (value) => formatNumber(value, language),
      formatBytes: (bytes) => formatBytes(bytes, language),
      formatDuration: (seconds) => formatDuration(seconds, language),
    };
  }, [language, direction, directionPreference]);

  return (
    <I18nContext.Provider value={value}>
      <div className="i18n-root" lang={language} dir={direction}>
        {children}
      </div>
    </I18nContext.Provider>
  );
};

export const useI18n = (): I18nContextValue => {
  const value = useContext(I18nContext);
  if (!value) {
    throw new Error("useI18n must be used inside I18nProvider");
  }
  return value;
};

/** Props for values that must remain LTR (URLs, IPs, ports, code) inside RTL layouts. */
export const ltrValueProps = { dir: "ltr" as const };
