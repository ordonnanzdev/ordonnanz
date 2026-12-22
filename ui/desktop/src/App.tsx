import { NotificationCenter } from "./components/NotificationCenter";
import { QuitTip } from "./components/QuitTip";
import { useEffect, useMemo, useState } from "react";
import { readOnReopen, shouldPoll } from "./polling";
import { AppShell } from "./components/AppShell";
import { ReleaseUpdateProvider } from "./components/ReleaseUpdate";
import { TruncatedText } from "./components/TruncatedText";
import { ShortcutsHelpDialog } from "./components/ShortcutsHelpDialog";
import { StatusBadge } from "./components/ui";
import type { StatusResponse } from "./bridge/types";
import { settingsApi, statusApi, type ShortcutsSettings } from "./daemonApi";
import {
  ShortcutsProvider,
  defaultShortcutSettings,
  desktopNavigationTarget,
  findShortcutAction,
  formatAriaKeyshortcuts,
  isShortcutEditableTarget,
  resolveShortcutBindings,
  shortcutActionForTarget,
  shortcutChordFromEvent,
} from "./shortcuts";
import {
  executeShortcutEffect,
  findOpenShortcutDialog,
  openElementHints,
} from "./shortcutEffects";
import { useTheme } from "./theme";
import { useI18n } from "./i18n";
import { preferencesFromAppearance } from "./themeRuntime";
import { applyWindowBehavior } from "./lifecycle";
import { networkTestHash, routingHash, screenLocationFromHash, type NetworkTestTab, type RoutingTab, type ScreenId } from "./navigation";
import { UiModeProvider } from "./uiMode";
import { ConnectionScreen } from "./screens/ConnectionScreen";
import { ConnectionTestsProvider } from "./connectionTests";
import { ProfilesScreen } from "./screens/ProfilesScreen";
import { LogsScreen } from "./screens/LogsScreen";
import { GamingScreen } from "./screens/GamingScreen";
import { ConnectionsScreen } from "./screens/ConnectionsScreen";
import { NetworkTestingScreen } from "./screens/NetworkTestingScreen";
import { RoutingWorkspace } from "./screens/RoutingWorkspace";
import { RoutingSystemScreen } from "./screens/RoutingSystemScreen";
import { SettingsScreen } from "./screens/SettingsScreen";
import { CoreScreen } from "./screens/CoreScreen";
import { PermissionsScreen } from "./screens/PermissionsScreen";
import { OnboardingWizard } from "./screens/OnboardingWizard";
import { DiagnosticsScreen } from "./screens/DiagnosticsScreen";
import { MonitoringScreen } from "./screens/MonitoringScreen";
import {
  readOnboardingState,
  writeOnboardingState,
  type OnboardingState,
} from "./onboarding";

const initialLocation = () =>
  screenLocationFromHash(typeof window === "undefined" ? "" : window.location.hash);

export const ScreenContent = ({
  screen,
  onNavigate,
  connectionsQuery = "",
  networkTestTab = "connection",
  onNetworkTestTabChange,
  routingTab = "rules",
  onRoutingTabChange,
  onOpenConnections,
  settingsSection,
  onboardingState,
  onStartOnboarding,
  onSkipOnboarding,
}: {
  screen: ScreenId;
  onNavigate: (screen: ScreenId) => void;
  connectionsQuery?: string;
  networkTestTab?: NetworkTestTab;
  onNetworkTestTabChange?: (tab: NetworkTestTab) => void;
  routingTab?: RoutingTab;
  onRoutingTabChange?: (tab: RoutingTab) => void;
  onOpenConnections?: (query: string) => void;
  settingsSection?: string;
  onboardingState?: OnboardingState;
  onStartOnboarding?: () => void;
  onSkipOnboarding?: () => void;
}) => {
  switch (screen) {
    case "connection":
      return (
        <ConnectionScreen
          onOpenPermissions={() => onNavigate("onboarding")}
          onNavigate={onNavigate}
        />
      );
    case "profiles":
      return <ProfilesScreen />;
    case "logs":
      return <LogsScreen />;
    case "gaming": return <GamingScreen />;
    case "connections":
      return <ConnectionsScreen key={connectionsQuery} initialQuery={connectionsQuery} />;
    case "routing":
      return <RoutingWorkspace tab={routingTab} onChange={(tab) => onRoutingTabChange?.(tab)}
        onOpenConnection={() => onNavigate("connection")} />;
    case "routing-system":
      return <RoutingSystemScreen onOpenConnections={onOpenConnections} />;
    case "route-tester":
      return <NetworkTestingScreen tab={networkTestTab} onChange={(tab) => onNetworkTestTabChange?.(tab)} />;
    case "core":
      return <CoreScreen onOpenPermissions={() => onNavigate("onboarding")} />;
    case "settings":
      return (
        <SettingsScreen
          initialSection={settingsSection}
          onboardingState={onboardingState}
          onStartOnboarding={onStartOnboarding}
          onSkipOnboarding={onSkipOnboarding}
        />
      );
    case "onboarding":
      return (
        <PermissionsScreen
          onNavigate={onNavigate}
          onStartOnboarding={onStartOnboarding}
        />
      );
    case "diagnostics":
      return <DiagnosticsScreen />;
    case "monitoring":
      return <MonitoringScreen />;
    default:
      return null;
  }
};

export const statusHeaderChanged = (
  previous: StatusResponse | null,
  next: StatusResponse,
): boolean =>
  !previous ||
  previous.state !== next.state ||
  previous.profile !== next.profile ||
  previous.generation !== next.generation;

export const App = () => {
  const { setPreferences } = useTheme();
  const { setLanguage, setDirectionPreference } = useI18n();
  const [screen, setScreen] = useState<ScreenId>(() => initialLocation().screen);
  const [connectionsQuery, setConnectionsQuery] = useState(() => initialLocation().query);
  const [networkTestTab, setNetworkTestTab] = useState<NetworkTestTab>(() => initialLocation().networkTestTab ?? "connection");
  const [routingTab, setRoutingTab] = useState<RoutingTab>(() => initialLocation().routingTab ?? "rules");
  const [coreStatus, setCoreStatus] = useState<StatusResponse | null>(null);
  const [coreUnavailable, setCoreUnavailable] = useState(false);
  const [shortcutsSettings, setShortcutsSettings] = useState<ShortcutsSettings>(() =>
    defaultShortcutSettings(),
  );
  const [shortcutHelpOpen, setShortcutHelpOpen] = useState(false);
  const [settingsSection, setSettingsSection] = useState<string | undefined>(undefined);
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const [onboardingState, setOnboardingState] = useState<OnboardingState>(() =>
    readOnboardingState(),
  );
  const bindings = useMemo(
    () => resolveShortcutBindings(shortcutsSettings),
    [shortcutsSettings],
  );
  const shortcutContext = useMemo(
    () => ({
      settings: shortcutsSettings,
      bindings,
      setShortcuts: setShortcutsSettings,
      helpOpen: shortcutHelpOpen,
      setHelpOpen: setShortcutHelpOpen,
    }),
    [shortcutsSettings, bindings, shortcutHelpOpen],
  );

  useEffect(() => {
    if (readOnboardingState() === "pending") setOnboardingOpen(true);
  }, []);

  useEffect(() => {
    let alive = true;
    readOnReopen(settingsApi.get, () => alive)
      .then(({ settings }) => {
        if (!alive) return;
        setPreferences(preferencesFromAppearance(settings.appearance));
        setLanguage(settings.locale.language === "fa" ? "fa" : "en");
        const direction = settings.locale.direction;
        setDirectionPreference(direction === "rtl" || direction === "ltr" ? direction : "auto");
        if (settings.shortcuts) setShortcutsSettings(settings.shortcuts);
        void applyWindowBehavior(settings.window);
      })
      .catch(() => {
        // Settings stay at the local default until the daemon is reachable.
      });
    return () => {
      alive = false;
    };
  }, [setPreferences, setLanguage, setDirectionPreference]);

  useEffect(() => {
    const onHash = () => {
      const location = screenLocationFromHash(window.location.hash);
      setScreen(location.screen);
      setSettingsSection(undefined);
      setConnectionsQuery(location.screen === "connections" ? location.query : "");
      setNetworkTestTab(location.networkTestTab ?? "connection");
      setRoutingTab(location.routingTab ?? "rules");
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    let alive = true;
    let polling = false;
    const poll = () => {
      if (!shouldPoll() || polling) return;
      polling = true;
      statusApi
        .status()
        .then((status) => {
          if (!alive) return;
          setCoreStatus((previous) =>
            statusHeaderChanged(previous, status) ? status : previous,
          );
          setCoreUnavailable(false);
        })
        .catch(() => {
          if (alive) setCoreUnavailable(true);
        })
        .finally(() => { polling = false; });
    };
    const onVisibility = () => {
      if (shouldPoll()) poll();
    };
    poll();
    const timer = setInterval(poll, 1000);
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibility);
    }
    return () => {
      alive = false;
      clearInterval(timer);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
    };
  }, []);

  const navigate = (next: ScreenId, options?: { settingsSection?: string }) => {
    setConnectionsQuery("");
    setSettingsSection(next === "settings" ? options?.settingsSection : undefined);
    setScreen(next);
    if (next === "route-tester") setNetworkTestTab("connection");
    if (next === "routing") setRoutingTab("rules");
    const hash = next === "route-tester" ? networkTestHash("connection") : "#" + next;
    if (typeof window !== "undefined" && window.location.hash !== hash) {
      window.location.hash = hash;
    }
  };

  const openTestTab = (tab: NetworkTestTab) => {
    setNetworkTestTab(tab);
    const hash = networkTestHash(tab);
    if (window.location.hash !== hash) window.location.hash = hash;
  };

  const openRoutingTab = (tab: RoutingTab) => {
    setRoutingTab(tab);
    const hash = routingHash(tab);
    if (window.location.hash !== hash) window.location.hash = hash;
  };

  const openConnections = (query: string) => {
    const trimmed = query.trim();
    setConnectionsQuery(trimmed);
    setSettingsSection(undefined);
    setScreen("connections");
    if (typeof window !== "undefined") {
      const nextHash = trimmed
        ? "#connections?q=" + encodeURIComponent(trimmed)
        : "#connections";
      if (window.location.hash !== nextHash) window.location.hash = nextHash;
    }
  };

  const toggleConnectionFromShortcut = async () => {
    try {
      const status = await statusApi.status();
      if (status.state === "stopping") return;
      const connected = status.state === "active" || status.state === "starting";
      const next = connected ? await statusApi.down(false) : await statusApi.up();
      setCoreStatus(next);
      setCoreUnavailable(false);
    } catch {
      setCoreUnavailable(true);
    }
  };

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing) return;
      if (event.key === "Escape" && shortcutHelpOpen) {
        setShortcutHelpOpen(false);
        return;
      }
      if (!shortcutsSettings.enabled) return;
      if (isShortcutEditableTarget(event.target)) return;
      const chord = shortcutChordFromEvent(event);
      if (!chord) return;
      const dialogOpen = findOpenShortcutDialog() !== null;
      const action = findShortcutAction(bindings, chord, "desktop");
      if (action) {
        if (action.id === "desktop.help") {
          if (dialogOpen && !shortcutHelpOpen) return;
          event.preventDefault();
          setShortcutHelpOpen((open) => !open);
          return;
        }
        if (shortcutHelpOpen || dialogOpen) return;
        if (action.id === "desktop.element-hints") {
          event.preventDefault();
          openElementHints();
          return;
        }
        const targetScreen = desktopNavigationTarget(action.id);
        if (targetScreen) {
          event.preventDefault();
          navigate(targetScreen);
          document.getElementById("main-content")?.focus({ preventScroll: true });
          return;
        }
        if (action.id === "desktop.connection.toggle") {
          event.preventDefault();
          void toggleConnectionFromShortcut();
        }
        return;
      }
      if (shortcutHelpOpen) return;
      const pageAction = findShortcutAction(bindings, chord, "page", screen, undefined,
        screen === "routing" ? routingTab : networkTestTab);
      if (pageAction && executeShortcutEffect(pageAction)) {
        event.preventDefault();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
    // navigate and toggleConnectionFromShortcut only call stable state setters.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [shortcutsSettings.enabled, shortcutHelpOpen, bindings, screen, networkTestTab, routingTab]);

  useEffect(() => {
    if (typeof document === "undefined") return;
    const apply = () => {
      document.querySelectorAll<HTMLElement>("[data-shortcut]").forEach((element) => {
        const target = element.getAttribute("data-shortcut");
        const action = target ? shortcutActionForTarget(target) : null;
        const binding = action ? (bindings[action.id] ?? "") : "";
        if (shortcutsSettings.enabled && binding) {
          element.setAttribute("aria-keyshortcuts", formatAriaKeyshortcuts(binding));
        } else {
          element.removeAttribute("aria-keyshortcuts");
        }
      });
    };
    apply();
    if (typeof MutationObserver === "undefined") return;
    const observer = new MutationObserver(apply);
    observer.observe(document.body, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, [shortcutsSettings.enabled, bindings]);

  const finishOnboarding = (outcome: "completed" | "skipped") => {
    writeOnboardingState(outcome);
    setOnboardingState(outcome);
    setOnboardingOpen(false);
  };

  const skipOnboarding = () => finishOnboarding("skipped");

  const shellState = coreUnavailable ? "unavailable" : coreStatus?.state ?? "idle";
  const statusSlot = (
    <div className="core-status" role="status" aria-live="polite">
      <StatusBadge status={shellState} />
      {!coreUnavailable && coreStatus?.profile && (
        <TruncatedText
          className="core-status__profile"
          text={coreStatus.profile}
          maxChars={42}
          dir="ltr"
        />
      )}
      {!coreUnavailable && coreStatus && coreStatus.generation > 0 && (
        <span className="core-status__generation" dir="ltr">gen {coreStatus.generation}</span>
      )}
    </div>
  );

  return (
    <UiModeProvider>
      <ConnectionTestsProvider>
        <ShortcutsProvider value={shortcutContext}>
          <AppShell active={screen} onNavigate={navigate} statusSlot={statusSlot} actions={<NotificationCenter />}>
            <ReleaseUpdateProvider>
              <ScreenContent
                screen={screen}
                onNavigate={navigate}
                networkTestTab={networkTestTab}
                onNetworkTestTabChange={openTestTab}
                routingTab={routingTab}
                onRoutingTabChange={openRoutingTab}
                connectionsQuery={connectionsQuery}
                onOpenConnections={openConnections}
                settingsSection={settingsSection}
                onboardingState={onboardingState}
                onStartOnboarding={() => setOnboardingOpen(true)}
                onSkipOnboarding={skipOnboarding}
              />
            </ReleaseUpdateProvider>
          </AppShell>
          <ShortcutsHelpDialog
            open={shortcutHelpOpen}
            bindings={bindings}
            currentScreen={screen}
            onClose={() => setShortcutHelpOpen(false)}
            onOpenSettings={() => {
              setShortcutHelpOpen(false);
              navigate("settings", { settingsSection: "settings-shortcuts" });
            }}
          />
          <OnboardingWizard
            open={onboardingOpen}
            onClose={finishOnboarding}
            onNavigate={navigate}
          />
          <QuitTip />
        </ShortcutsProvider>
      </ConnectionTestsProvider>
    </UiModeProvider>
  );
};
