import { notify } from "../notifications";
import { useEffect, useId, useMemo, useState } from "react";
import { SecretInput } from "../components/SecretInput";
import { SECURITY_SETTINGS_CHANGED, SECURITY_TIPS, SecurityPolicyField } from "../postQuantum";
import { useI18n } from "../i18n";
import {
  profilesApi,
  settingsApi,
  statusApi,
  type SettingsBackup,
  type SettingsBackupDocument,
  type EncryptedSettingsBackup,
  type SettingsDocument,
  type SettingsResponse,
  type ShortcutsSettings,
} from "../daemonApi";
import {
  defaultShortcutSettings,
  filterShortcutActions,
  findShortcutConflicts,
  formatShortcut,
  resolveShortcutBindings,
  shortcutDirectorySections,
  useShortcuts,
  type ShortcutActionDefinition,
} from "../shortcuts";
import { ShortcutRecorder } from "../components/ShortcutRecorder";
import type { ProfileView } from "../bridge/types";
import { nativeChooseWidgetIcon, nativeInstallTunHelper, previousMacVersion } from "../bridge/client";
import { applyWindowBehavior } from "../lifecycle";
import { currentPlatform, type DesktopPlatform } from "../platform";
import { preferencesFromAppearance } from "../themeRuntime";
import {
  readOnboardingState,
  writeOnboardingState,
  type OnboardingState,
} from "../onboarding";
import { TIPS_CHANGED_EVENT, tipPagesForPlatform, readDismissedTips, resetPageTips, resetTip } from "../tips";
import { useUiMode, type UiMode } from "../uiMode";
import { useDesktopLayout } from "../desktopLayout";
import { THEME_PACKS, ACCENTS, applyThemePackSelection } from "../themeRuntime";
import { useTheme } from "../theme";
import {
  Badge,
  ContextHelp,
  ContextHelpPopover,
  Button,
  Dialog,
  DialogActions,
  ErrorBanner,
  Field,
  LiveRegion,
  Panel,
  Tabs,
  SelectField,
  StatusBadge,
  Switch,
  TextAreaField,
  TextField,
} from "../components/ui";

const dockVisibilityHelp = "Use the menu bar icon to reopen ordonnanz. Hiding the Dock icon also removes the app from Command-Tab. Turn on Close to tray to keep running when you close the window.";
const previousVersionHelp = "The installer keeps one archive outside Applications. Deleting it leaves your current app, profiles and connection unchanged.";
const backupSecretsHint = "Turn on to include subscription secrets such as HWID and custom parameters in the backup.";
const backupSecretsHelp = "Secrets are included only when you turn this option on. A plain backup with secrets is readable by anyone who has the file; encrypt it with a passphrase or keep it private. When this option is off, secrets are left out of the backup and restoring keeps your current local secrets.";
const onboardingChecks = "Onboarding checks your local ordonnanz service, explains which connection modes work on this computer and offers optional display preferences. It only reads local capabilities and never sends data anywhere. Skipping stops it from opening automatically when the app starts; you can run it again from here at any time.";
const widgetControlsHelp = "Widgets and Control Center controls toggle the same connection as the app. Changes apply after Save; macOS may take a few seconds to refresh the widget or control. Control Center and menu bar controls require macOS 26 or later.";

export const describeFailure = (error: unknown): string => {
  if (error && typeof error === "object" && "detail" in error) {
    const detail = (error as {
      detail?: { code?: string; message?: string; hint?: string | null };
    }).detail;
    if (detail?.message) {
      const prefix = detail.code ? `${detail.code}: ` : "";
      const hint = detail.hint ? ` — ${detail.hint}` : "";
      return `${prefix}${detail.message}${hint}`;
    }
  }
  if (error instanceof Error) return error.message;
  return "The daemon rejected the request.";
};

export const BACKUP_SECTION_KEYS = [
  "appearance",
  "locale",
  "window",
  "connection",
  "testing",
  "subscriptions",
  "logging",
  "integrations",
  "updates",
  "native_surfaces",
  "shortcuts",
  "security",
] as const;

export const WIDGET_ICON_OPTIONS = [
  { id: "app", label: "App icon (workspace artwork)" },
  { id: "shield", label: "macOS Shield" },
  { id: "lock", label: "macOS Lock" },
  { id: "globe", label: "macOS Globe" },
  { id: "network", label: "macOS Network" },
  { id: "bolt", label: "macOS Bolt" },
  { id: "moon", label: "macOS Moon" },
  { id: "custom", label: "Custom image (widget only)" },
] as const;

export const SETTINGS_SECTION_BUTTONS = [
  { id: "settings-appearance", label: "Appearance" },
  { id: "settings-shortcuts", label: "Shortcuts" },
  { id: "settings-window", label: "Window and tray" },
  { id: "settings-connection-protection", label: "Connection protection" },
  { id: "settings-language", label: "Language" },
  { id: "settings-native-surfaces", label: "macOS widgets & controls" },
  { id: "settings-linux", label: "Linux desktop" },
  { id: "settings-backup", label: "Backup & restore" },
  { id: "settings-security", label: "Post-quantum security" },
  { id: "settings-tips", label: "Tips" },
  { id: "settings-onboarding", label: "Onboarding" },
] as const;

const SETTINGS_TAB_META: Record<string, { group: string }> = {
  "settings-appearance": { group: "Interface" },
  "settings-shortcuts": { group: "Interface" },
  "settings-window": { group: "Interface" },
  "settings-language": { group: "Interface" },
  "settings-native-surfaces": { group: "Interface" },
  "settings-linux": { group: "Interface" },
  "settings-connection-protection": { group: "Security & backup" },
  "settings-security": { group: "Security & backup" },
  "settings-backup": { group: "Security & backup" },
  "settings-tips": { group: "Help & setup" },
  "settings-onboarding": { group: "Help & setup" },
};

/** Settings sections available on the host platform. */
export const settingsSectionsForPlatform = (
  platform: DesktopPlatform = currentPlatform(),
) =>
  SETTINGS_SECTION_BUTTONS.filter(
    (section) =>
      (section.id !== "settings-native-surfaces" || platform === "macos")
      && (section.id !== "settings-linux" || platform === "linux")
      && (section.id !== "settings-connection-protection" || platform === "macos" || platform === "linux" || platform === "windows"),
  );

export type BackupSectionKey = (typeof BACKUP_SECTION_KEYS)[number];

/** Backup sections available on the host platform. */
export const backupSectionsForPlatform = (
  platform: DesktopPlatform = currentPlatform(),
): BackupSectionKey[] =>
  BACKUP_SECTION_KEYS.filter(
    (key) => platform === "macos" || key !== "native_surfaces",
  );

export const BACKUP_SECTION_LABELS: Record<BackupSectionKey, string> = {
  appearance: "Appearance and theme",
  locale: "Language and direction",
  window: "Window, tray and core",
  connection: "Connection defaults",
  testing: "Network test defaults",
  subscriptions: "Subscription defaults",
  logging: "Logging",
  integrations: "Integrations and local API",
  updates: "Updates",
  native_surfaces: "macOS widgets and controls",
  shortcuts: "Keyboard shortcuts",
  security: "Post-quantum security",
};

const isEncryptedBackup = (document: SettingsBackupDocument): document is EncryptedSettingsBackup =>
  document.schema_version === 2;

const base64Pattern = /^[A-Za-z0-9+/]+={0,2}$/;

export const parseBackupJson = (raw: string): SettingsBackupDocument => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Backup is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object") {
    throw new Error("Backup must be an object.");
  }
  const candidate = parsed as Partial<SettingsBackupDocument> & Record<string, unknown>;
  if (candidate.schema_version === 1) {
    const plain = candidate as Partial<SettingsBackup>;
    if (!plain.settings || typeof plain.settings !== "object") {
      throw new Error("Backup is missing its settings object.");
    }
    if ((plain.settings as SettingsDocument).schema_version !== 1) {
      throw new Error("Backup settings schema_version must be 1.");
    }
    if (
      plain.sections !== undefined
      && (!Array.isArray(plain.sections)
        || plain.sections.some((section) => typeof section !== "string"))
    ) {
      throw new Error("Backup sections must be an array of section names.");
    }
    if (plain.include_secrets !== undefined && typeof plain.include_secrets !== "boolean") {
      throw new Error("Backup include_secrets must be a boolean.");
    }
    return candidate as SettingsBackup;
  }
  if (candidate.schema_version === 2) {
    const encrypted = candidate as Partial<EncryptedSettingsBackup>;
    const strings = ["format", "algorithm", "kdf", "salt", "nonce", "ciphertext"] as const;
    if (
      encrypted.format !== "ordonnanz-settings-backup"
      || encrypted.algorithm !== "chacha20-poly1305"
      || encrypted.kdf !== "pbkdf2-hmac-sha256"
      || typeof encrypted.kdf_iterations !== "number"
      || !Number.isInteger(encrypted.kdf_iterations)
      || encrypted.kdf_iterations <= 0
      || strings.some((key) => typeof encrypted[key] !== "string" || encrypted[key] === "")
    ) {
      throw new Error("Encrypted backup schema_version 2 is missing encryption metadata.");
    }
    for (const key of ["salt", "nonce", "ciphertext"] as const) {
      const value = encrypted[key] as string;
      if (value.length % 4 !== 0 || !base64Pattern.test(value)) {
        throw new Error(`Encrypted backup ${key} is not valid base64.`);
      }
    }
    if (encrypted.exported_at !== undefined && encrypted.exported_at !== null && typeof encrypted.exported_at !== "number") {
      throw new Error("Encrypted backup exported_at must be a number or null.");
    }
    return candidate as EncryptedSettingsBackup;
  }
  throw new Error("Backup schema_version must be 1 (plain) or 2 (encrypted).");
};

export const backupIsEncrypted = (document: SettingsBackupDocument): boolean =>
  isEncryptedBackup(document);

export interface SettingsScreenProps {
  initial?: SettingsResponse;
  onSaved?: (response: SettingsResponse) => void;
  initialSection?: string;
  onboardingState?: OnboardingState;
  onStartOnboarding?: () => void;
  onSkipOnboarding?: () => void;
}

export const SettingsScreen = ({
  initial,
  onSaved,
  initialSection,
  onboardingState: onboardingStateProp,
  onStartOnboarding,
  onSkipOnboarding,
}: SettingsScreenProps) => {
  const { t, setLanguage, setDirectionPreference } = useI18n();
  const { setPreferences } = useTheme();
  const { mode: uiMode, setMode: setUiMode } = useUiMode();
  const {
    layout,
    setLayout,
    switchLabels,
    setSwitchLabels,
    sidebarConnectionPanel,
    setSidebarConnectionPanel,
  } = useDesktopLayout();
  const compact = layout === "compact";
  const dockHelpId = useId();
  const { setShortcuts } = useShortcuts();
  const platform = currentPlatform();
  const sections = settingsSectionsForPlatform(platform);
  const availableBackupSections = backupSectionsForPlatform(platform);
  const tipPages = tipPagesForPlatform(platform);
  const [saved, setSaved] = useState<SettingsDocument | null>(initial?.settings ?? null);
  const [killSwitchSupported, setKillSwitchSupported] = useState(
    initial?.capabilities.some(({ key, supported }) => key === "connection.kill_switch" && supported) ?? false,
  );
  const [draft, setDraft] = useState<SettingsDocument | null>(initial?.settings ?? null);
  const [profiles, setProfiles] = useState<ProfileView[]>([]);
  const [loading, setLoading] = useState(!initial);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [previousVersion, setPreviousVersion] = useState<boolean | null>(null);
  const [confirmRemoval, setConfirmRemoval] = useState(false);
  const previousVersionStatus = previousVersion === null ? "Archive status unknown"
    : previousVersion ? "Archive available" : "No saved version";
  useEffect(() => {
    if (platform !== "macos") return;
    let active = true;
    previousMacVersion(false)
      .then((exists) => { if (active) setPreviousVersion(exists); })
      .catch(() => { if (active) setPreviousVersion(null); });
    return () => { active = false; };
  }, [platform]);
  const [backupText, setBackupText] = useState("");
  const [backupBusy, setBackupBusy] = useState(false);
  const [backupSections, setBackupSections] = useState<string[]>(() => [
    ...backupSectionsForPlatform(platform),
  ]);
  const [includeBackupSecrets, setIncludeBackupSecrets] = useState(false);
  const [encryptBackup, setEncryptBackup] = useState(false);
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [backupConfirmPassphrase, setBackupConfirmPassphrase] = useState("");
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [dismissedTips, setDismissedTips] = useState<string[]>(() => readDismissedTips());
  const [localOnboardingState, setLocalOnboardingState] = useState<OnboardingState>(() =>
    readOnboardingState(),
  );
  const onboardingState = onboardingStateProp ?? localOnboardingState;
  const [widgetIconBusy, setWidgetIconBusy] = useState(false);
  const [widgetIconNotice, setWidgetIconNotice] = useState<string | null>(null);
  const [recordingShortcut, setRecordingShortcut] = useState<string | null>(null);
  const [shortcutSearch, setShortcutSearch] = useState("");
  const [activeSection, setActiveSection] = useState<string>(() =>
    typeof initialSection === "string" &&
    settingsSectionsForPlatform(platform).some((section) => section.id === initialSection)
      ? initialSection
      : sections[0].id,
  );

  const applyRuntime = (settings: SettingsDocument) => {
    setPreferences(preferencesFromAppearance(settings.appearance));
    setLanguage("en");
    const direction = settings.locale.direction;
    setDirectionPreference(direction === "rtl" || direction === "ltr" ? direction : "auto");
    setShortcuts(settings.shortcuts ?? defaultShortcutSettings());
    void applyWindowBehavior(settings.window);
  };

  useEffect(() => {
    if (onboardingStateProp) setLocalOnboardingState(onboardingStateProp);
  }, [onboardingStateProp]);

  useEffect(() => {
    const syncDismissed = () => setDismissedTips(readDismissedTips());
    window.addEventListener(TIPS_CHANGED_EVENT, syncDismissed);
    return () => window.removeEventListener(TIPS_CHANGED_EVENT, syncDismissed);
  }, []);

  useEffect(() => {
    if (
      typeof initialSection === "string"
      && settingsSectionsForPlatform(platform).some((section) => section.id === initialSection)
    ) {
      setActiveSection(initialSection);
      setRecordingShortcut(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialSection, platform]);

  useEffect(() => {
    let alive = true;
    profilesApi
      .list()
      .then((list) => {
        if (alive) setProfiles(list);
      })
      .catch(() => {
        // The profile selector can still show the saved target value without the list.
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    if (initial) {
      applyRuntime(initial.settings);
      return;
    }
    let alive = true;
    settingsApi
      .get()
      .then((response) => {
        if (!alive) return;
        setSaved(response.settings);
        setKillSwitchSupported(response.capabilities.some(({ key, supported }) => key === "connection.kill_switch" && supported));
        setDraft(response.settings);
        setLoading(false);
        applyRuntime(response.settings);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => {
      alive = false;
    };
    // Runtime setters are stable enough for initial load.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initial]);

  const dirty = useMemo(
    () => Boolean(draft && saved && JSON.stringify(draft) !== JSON.stringify(saved)),
    [draft, saved],
  );

  const update = (mutator: (next: SettingsDocument) => void) => {
    if (!draft) return;
    const next = structuredClone(draft);
    mutator(next);
    setDraft(next);
  };

  const updateShortcuts = (mutator: (next: ShortcutsSettings) => void) => {
    update((next) => {
      const current = next.shortcuts ?? defaultShortcutSettings();
      next.shortcuts = {
        enabled: current.enabled,
        show_hints: current.show_hints,
        vim_keys: current.vim_keys ?? true,
        bindings: { ...current.bindings },
      };
      mutator(next.shortcuts);
    });
  };

  const resetAllShortcuts = () => {
    updateShortcuts((next) => {
      next.bindings = {};
    });
    notify("Shortcut defaults restored for this operating system. Save settings to apply.");
  };

  const save = async () => {
    if (!draft) return;
    if (findShortcutConflicts(resolveShortcutBindings(draft.shortcuts, platform), platform).length > 0) {
      setError("Resolve duplicate shortcuts before saving.");
      return;
    }
    setRecordingShortcut(null);
    setSaving(true);
    setError(null);
    try {
      if (platform === "macos" && Boolean(saved?.connection.kill_switch) !== Boolean(draft.connection.kill_switch)) {
        const status = await statusApi.status();
        if (status.state !== "idle" && status.state !== "error") {
          throw new Error("Disconnect before changing the kill switch.");
        }
        await nativeInstallTunHelper();
      }
      const response = await settingsApi.update({
        ...draft,
        locale: { ...draft.locale, language: "en" },
      });
      setSaved(response.settings);
      setDraft(response.settings);
      applyRuntime(response.settings);
      onSaved?.(response);
      window.dispatchEvent(new Event(SECURITY_SETTINGS_CHANGED));
      notify("Settings saved.");
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setSaving(false);
    }
  };

  const chooseCustomWidgetIcon = async () => {
    if (widgetIconBusy) return;
    setWidgetIconBusy(true);
    setWidgetIconNotice(null);
    setError(null);
    try {
      const imported = await nativeChooseWidgetIcon();
      if (imported) {
        setWidgetIconNotice("Custom widget image updated. Save settings to apply.");
      }
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setWidgetIconBusy(false);
    }
  };

  const reset = async () => {
    setConfirmReset(false);
    setSaving(true);
    setError(null);
    try {
      const response = await settingsApi.reset();
      setSaved(response.settings);
      setDraft(response.settings);
      applyRuntime(response.settings);
      onSaved?.(response);
      window.dispatchEvent(new Event(SECURITY_SETTINGS_CHANGED));
      notify("Settings reset to defaults.");
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setSaving(false);
    }
  };

  const toggleBackupSection = (key: BackupSectionKey) => {
    setBackupSections((previous) => {
      if (!previous.includes(key)) {
        return availableBackupSections.filter((candidate) => candidate === key || previous.includes(candidate));
      }
      return previous.filter((candidate) => candidate !== key);
    });
  };

  const restoreSecurityTip = async (id: string) => {
    setError(null);
    try {
      const response = await settingsApi.updateSecurityTip(id, false);
      const dismissed = response.settings.security?.dismissed_tips ?? [];
      setSaved(response.settings);
      setDraft((previous) => previous ? {
        ...previous,
        security: {
          post_quantum_policy: previous.security?.post_quantum_policy ?? "warn",
          dismissed_tips: dismissed,
        },
      } : previous);
      onSaved?.(response);
      window.dispatchEvent(new Event(SECURITY_SETTINGS_CHANGED));
    } catch (failure) {
      setError(describeFailure(failure));
    }
  };

  const resetTipsForPage = (pageId: string, label: string) => {
    setDismissedTips((previous) => resetPageTips(previous, pageId));
    notify(`All ${label} tips will be shown again.`);
  };

  const resetSingleTip = (tipId: string, title: string) => {
    setDismissedTips((previous) => resetTip(previous, tipId));
    notify(`${title} tip will be shown again on its page.`);
  };

  const skipOnboarding = () => {
    writeOnboardingState("skipped");
    setLocalOnboardingState("skipped");
    onSkipOnboarding?.();
    notify("Onboarding skipped. You can start it again from this page whenever you like.");
  };

  const onboardingStatusTitle =
    onboardingState === "completed"
      ? "Onboarding completed"
      : onboardingState === "skipped"
        ? "Onboarding skipped"
        : "Onboarding is ready to run";
  const onboardingStatusDetail =
    onboardingState === "completed"
      ? "You finished the step-by-step setup. You can run it again whenever you like."
      : onboardingState === "skipped"
        ? "It will not open automatically when the app starts. You can start it again from here."
        : "It opens automatically when the app starts until you finish or skip it.";
  const onboardingActions = (
    <div className="settings-backup-actions">
      <Button variant="ghost" shortcut="settings.onboarding-skip" onClick={skipOnboarding}>
        Skip onboarding
      </Button>
      <Button variant="primary" shortcut="settings.onboarding-start" onClick={() => onStartOnboarding?.()}>
        {onboardingState === "pending" ? "Start onboarding now" : "Run onboarding again"}
      </Button>
    </div>
  );

  const exportBackup = async () => {
    setBackupBusy(true);
    setError(null);
    try {
      if (backupSections.length === 0) {
        throw new Error("Select at least one settings section to export.");
      }
      if (encryptBackup) {
        if (backupPassphrase.length < 8) {
          throw new Error("Backup passphrase must be at least 8 characters.");
        }
        if (backupPassphrase !== backupConfirmPassphrase) {
          throw new Error("Passphrase confirmation does not match.");
        }
      }
      const backup = await settingsApi.exportDocument({
        sections: availableBackupSections.filter((key) => backupSections.includes(key)),
        include_secrets: includeBackupSecrets,
        ...(encryptBackup ? { passphrase: backupPassphrase } : {}),
      });
      setBackupText(JSON.stringify(backup, null, 2));
      if (encryptBackup) {
        setBackupPassphrase("");
        setBackupConfirmPassphrase("");
        notify(includeBackupSecrets
          ? "Encrypted settings backup exported for the selected sections including secret fields."
          : "Encrypted settings backup exported for the selected sections without secret fields.");
      } else {
        notify(includeBackupSecrets
          ? "Settings backup exported for the selected sections including secret fields."
          : "Settings backup exported for the selected sections without secret subscription fields.");
      }
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setBackupBusy(false);
    }
  };

  const restoreBackup = async () => {
    setBackupBusy(true);
    setError(null);
    try {
      const backup = parseBackupJson(backupText);
      const encrypted = isEncryptedBackup(backup);
      if (encrypted && !restorePassphrase) {
        throw new Error("Enter the backup passphrase to restore this encrypted backup.");
      }
      const response = await settingsApi.restoreDocument({
        backup,
        ...(encrypted ? { passphrase: restorePassphrase } : {}),
      });
      setSaved(response.settings);
      setDraft(response.settings);
      applyRuntime(response.settings);
      onSaved?.(response);
      window.dispatchEvent(new Event(SECURITY_SETTINGS_CHANGED));
      setRestorePassphrase("");
      notify(encrypted ? "Encrypted backup restored." : "Backup restored.");
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setBackupBusy(false);
    }
  };

  const displayControls = (
    <div className="settings-fields">
      <SelectField
        label="Desktop layout"
        value={layout}
        hint={layout === "compact" ? "Applies immediately on this desktop."
          : "Compact puts everyday pages at the top of the sidebar. Detailed uses the original layout. Your choice applies immediately on this desktop."}
        onChange={(event) => setLayout(event.target.value === "detailed" ? "detailed" : "compact")}
      >
        <option value="compact">Compact</option>
        <option value="detailed">Detailed</option>
      </SelectField>
      <SelectField
        label="Switch state labels"
        value={switchLabels}
        hint="Show On or Off next to every switch. Applies immediately on this desktop."
        onChange={(event) => {
          const value = event.target.value;
          setSwitchLabels(value === "left" || value === "right" ? value : "hidden");
        }}
      >
        <option value="hidden">Hidden</option>
        <option value="left">Left of switch</option>
        <option value="right">Right of switch</option>
      </SelectField>
      <Switch
        checked={sidebarConnectionPanel}
        onChange={setSidebarConnectionPanel}
        label="Sidebar connection panel"
        hint="Show connection status, live session telemetry and a quick Connect or Disconnect action below Import profile when you leave Connection. On by default; applies immediately on this desktop."
      />
    </div>
  );

  if (loading) {
    return (
      <Panel title={t("settings.title")}>
        <p role="status">Loading settings…</p>
      </Panel>
    );
  }
  if (!draft) {
    return (
      <Panel title={t("settings.title")}>
        {error && <ErrorBanner message={error} />}
        {displayControls}
      </Panel>
    );
  }

  const appearance = draft.appearance;
  const killSwitchModeSupported = ["tun", "tun+system-proxy", "tun+local-proxy"].includes(draft.connection.mode);
  const killSwitchChanged = Boolean(draft.connection.kill_switch) !== Boolean(saved?.connection.kill_switch);
  const protectionNotice = !killSwitchSupported ? "Kill switch requires a compatible TUN helper."
    : !draft.connection.kill_switch && !killSwitchModeSupported ? "Select a helper-based TUN mode in Core to enable the kill switch."
      : killSwitchChanged ? "Disconnect before saving kill switch changes." : null;
  const shortcutsDraft = draft.shortcuts ?? defaultShortcutSettings();
  const effectiveBindings = resolveShortcutBindings(shortcutsDraft, platform);
  const shortcutConflicts = findShortcutConflicts(effectiveBindings, platform);
  const changesPending = dirty || saving;
  const settingsError = error && <ErrorBanner message={error}
    action={<Button size="sm" onClick={() => setError(null)}>Dismiss</Button>} />;
  const filteredShortcutSections = shortcutDirectorySections(undefined, platform)
    .map((section) => ({
      ...section,
      groups: section.groups
        .map((group) => ({
          ...group,
          actions: filterShortcutActions(
            group.actions,
            shortcutSearch,
            effectiveBindings,
            platform,
            section.title,
          ),
        }))
        .filter((group) => group.actions.length > 0),
    }))
    .filter((section) => section.groups.length > 0);
  const renderShortcutRow = (action: ShortcutActionDefinition) => {
    const binding = effectiveBindings[action.id] ?? "";
    return (
      <li key={action.id} className="shortcut-settings-row">
        <div className="shortcut-settings-row__text">
          <strong>{action.label}</strong>
          {layout === "detailed" && <p className="ui-field__hint">{action.description}</p>}
        </div>
        <div className="shortcut-settings-row__controls">
          <ShortcutRecorder
            actionId={action.id}
            actionLabel={action.label}
            binding={binding}
            platform={platform}
            recording={recordingShortcut === action.id}
            onRecordingChange={(recording) =>
              setRecordingShortcut(recording ? action.id : null)}
            onChange={(chord) =>
              updateShortcuts((next) => {
                next.bindings = { ...next.bindings, [action.id]: chord };
              })}
          />
          <Button
            size="sm"
            variant="ghost"
            aria-label={`Reset shortcut for ${action.label}`}
            disabled={shortcutsDraft.bindings[action.id] === undefined}
            onClick={() =>
              updateShortcuts((next) => {
                const bindings = { ...next.bindings };
                delete bindings[action.id];
                next.bindings = bindings;
              })}
          >
            Reset
          </Button>
        </div>
      </li>
    );
  };

  return (
    <div className="settings-screen">
      {!changesPending && settingsError}
      <LiveRegion message={saving ? "Saving changes…" : dirty ? "Unsaved changes" : ""} />

      <div className="settings-tabs">
        <Tabs
          ariaLabel="Settings sections"
          active={activeSection}
          onChange={setActiveSection}
          keepMounted
          orientation="vertical"
          tabs={[
            {
              id: "settings-appearance",
              label: "Appearance",
              shortcut: "settings.tab.appearance",
              content: (
                <Panel id="settings-appearance" title={t("settings.appearance")}
                  guidance="Desktop layout, theme and display preferences.">
          {displayControls}
          {compact && <div className="ui-help-row">
            <strong>{t("settings.themePack")}</strong>
            <ContextHelp label="Compare theme packs">
              <ul>
                {THEME_PACKS.map((pack) => <li key={pack.id}><strong>{pack.label}</strong> {pack.description}</li>)}
              </ul>
            </ContextHelp>
          </div>}
          <div className="theme-pack-grid" role="radiogroup" aria-label={t("settings.themePack")}>
            {THEME_PACKS.map((pack) => (
              <button
                key={pack.id}
                type="button"
                role="radio"
                aria-checked={appearance.theme_pack === pack.id}
                className={`theme-card ${appearance.theme_pack === pack.id ? "theme-card--active" : ""}`}
                onClick={() => update((next) => { next.appearance = applyThemePackSelection(next.appearance, pack.id); })}
              >
                <span className="theme-card__name">{pack.label}</span>
                {layout === "detailed" && <span className="theme-card__description">{pack.description}</span>}
              </button>
            ))}
          </div>
          <div className="settings-fields">
            <SelectField
              label={t("settings.appearanceMode")}
              value={appearance.appearance}
              onChange={(event) => update((next) => { next.appearance.appearance = event.target.value; })}
              hint="System follows your operating system theme; choose Light or Dark to override it."
            >
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </SelectField>
            <SelectField
              label={t("settings.accent")}
              value={appearance.accent}
              onChange={(event) => update((next) => { next.appearance.accent = event.target.value; })}
            >
              {ACCENTS.map((accent) => (
                <option key={accent.id} value={accent.id}>{accent.label}</option>
              ))}
            </SelectField>
            <SelectField
              label={t("settings.density")}
              value={appearance.density}
              onChange={(event) => update((next) => { next.appearance.density = event.target.value; })}
            >
              <option value="comfortable">Comfortable</option>
              <option value="compact">Compact</option>
            </SelectField>
            <SelectField
              label={t("settings.motion")}
              value={appearance.motion}
              onChange={(event) => update((next) => { next.appearance.motion = event.target.value; })}
            >
              <option value="full">Full</option>
              <option value="reduced">Reduced</option>
            </SelectField>
            <TextField
              label={t("settings.fontSize")}
              type="number"
              min={10}
              max={24}
              value={appearance.font_size}
              onChange={(event) => update((next) => { next.appearance.font_size = Number(event.target.value); })}
            />
            <SelectField
              label={t("settings.fontFamily")}
              value={appearance.font_family}
              onChange={(event) => update((next) => { next.appearance.font_family = event.target.value; })}
            >
              <option value="system">System UI</option>
              <option value="sans">Sans serif</option>
              <option value="serif">Serif</option>
              <option value="mono">Monospace</option>
            </SelectField>
          </div>
          <div className="settings-preference-grid">
            <section className="settings-preference-card" aria-label="Interface mode">
              <SelectField
                label="Interface mode"
                shortcut="settings.interface-mode"
                value={uiMode}
                onChange={(event) => {
                  const next: UiMode = event.target.value === "advanced" ? "advanced" : "basic";
                  setUiMode(next);
                  notify(next === "advanced" ? "Interface mode: Advanced." : "Interface mode: Basic.");
                }}
                hint="Basic keeps Connection and Profiles simpler with double-click profile editing; Advanced adds technical metrics, diagnostics, paths and export actions. Saved locally for this desktop."
              >
                <option value="basic">Basic</option>
                <option value="advanced">Advanced</option>
              </SelectField>
            </section>
            <section className="settings-preference-card" aria-label={t("settings.transparency")}>
              <Switch
                checked={appearance.transparency}
                onChange={(checked) => update((next) => { next.appearance.transparency = checked; })}
                label={t("settings.transparency")}
                hint="Frost uses translucent surfaces with an opaque fallback when transparency is reduced."
              />
            </section>
          </div>
                </Panel>
              ),
            },
            {
              id: "settings-shortcuts",
              label: "Shortcuts",
              shortcut: "settings.tab.shortcuts",
              content: (
                <Panel
                  id="settings-shortcuts"
                  title="Keyboard shortcuts"
                  guidance="Defaults follow your operating system. Select a key button and press the new combination. Press Backspace or Delete to clear the shortcut, or Escape to cancel. Work without a mouse: switch screens, connect, and control the terminal dashboard. Save to apply."
                >
          <div className="settings-fields">
            <Switch
              checked={shortcutsDraft.enabled}
              onChange={(checked) => updateShortcuts((next) => { next.enabled = checked; })}
              label="Enable keyboard shortcuts"
              hint="Turn app and terminal shortcuts on or off. Escape and Ctrl+C always keep working."
            />
            <Switch
              checked={shortcutsDraft.show_hints}
              onChange={(checked) => updateShortcuts((next) => { next.show_hints = checked; })}
              label="Show shortcut hints"
              hint="Show key labels next to navigation items and in the terminal footer."
            />
            <Switch
              checked={shortcutsDraft.vim_keys ?? true}
              onChange={(checked) => updateShortcuts((next) => { next.vim_keys = checked; })}
              label="Enable Vim-style terminal keys"
              hint="In ordonnanz tui: j/k move the selection, h/l switch tabs, and g/G jump to the first or last tab."
            />
          </div>
          {shortcutConflicts.length > 0 && (
            <div className="ui-error-banner" role="alert">
              <div>
                <strong>Resolve duplicate shortcuts before saving:</strong>{" "}
                {shortcutConflicts
                  .map(
                    (conflict) =>
                      `${formatShortcut(conflict.binding, platform)} is used by ${conflict.actions
                        .map((action) => action.label)
                        .join(" and ")}`,
                  )
                  .join("; ")}
                .
              </div>
            </div>
          )}
          {activeSection === "settings-shortcuts" && (
            <>
              <div className="settings-fields">
                <TextField
                  label="Search shortcuts"
                  shortcut="settings.shortcuts-search"
                  type="search"
                  value={shortcutSearch}
                  onChange={(event) => setShortcutSearch(event.target.value)}
                  placeholder="Page, section, element or key"
                  hint="Search every shortcut across the desktop app, every page and the terminal dashboard."
                />
              </div>
              {filteredShortcutSections.length === 0 ? (
                <p className="ui-field__hint" role="status">
                  No shortcuts match “{shortcutSearch.trim()}”.
                </p>
              ) : (
                filteredShortcutSections.map((section) => (
                  <section
                    key={section.id}
                    className="settings-shortcuts-section"
                    aria-labelledby={`settings-shortcuts-${section.id}`}
                  >
                    <div className={compact ? "ui-help-row" : undefined}>
                      <h3 id={`settings-shortcuts-${section.id}`}>{section.title}</h3>
                      {section.kind === "page" && (
                        <ContextHelp label={`About ${section.title} shortcuts`}>
                          <p className="ui-field__hint">
                            Shortcuts for this page: numbers jump to sections or tabs, letters use
                            primary controls, and Element shortcuts ({formatShortcut(
                              effectiveBindings["desktop.element-hints"] ?? "",
                              platform,
                            )}) labels every visible control.
                          </p>
                        </ContextHelp>
                      )}
                      {section.kind === "global" && (
                        <ContextHelp label={`About ${section.title}`}><p className="ui-field__hint">
                          Defaults follow your OS (Command on macOS, Ctrl on Windows/Linux); keys
                          are ignored while typing in a field.
                        </p></ContextHelp>
                      )}
                      {section.kind === "terminal" && (
                        <ContextHelp label={`About ${section.title}`}><p className="ui-field__hint">
                          Keys that work in the terminal dashboard launched with ordonnanz tui. Vim
                          keys can be turned on or off; Ctrl+C always quits.
                        </p></ContextHelp>
                      )}
                    </div>
                    {section.groups.map((group) => (
                      <div key={group.group} className="shortcut-settings-group">
                        <h4>{group.group}</h4>
                        <ul className="shortcut-settings-list">
                          {group.actions.map((action) => renderShortcutRow(action))}
                        </ul>
                      </div>
                    ))}
                  </section>
                ))
              )}
              <div className="settings-backup-actions">
                <Button size="sm" shortcut="settings.shortcuts-reset-all" onClick={resetAllShortcuts}>
                  Reset all shortcuts to defaults
                </Button>
              </div>
            </>
          )}
                </Panel>
              ),
            },
            {
              id: "settings-window",
              label: "Window and tray",
              shortcut: "settings.tab.window",
              content: (
                <Panel
                  id="settings-window"
                  title={t("settings.windowTray")}
                  guidance={compact ? "Manage background core behavior and reconnect on app launch on the Core page."
                    : "Window, tray, and connection recovery preferences."}
                >
          <div className="settings-fields">
            <Switch
              checked={draft.window.close_to_tray}
              onChange={(checked) => update((next) => { next.window.close_to_tray = checked; })}
              label="Close to tray"
              hint="Closing the window hides the app in the tray and keeps it running; use Quit to actually close it."
            />
            <Switch
              checked={draft.window.start_minimized}
              onChange={(checked) => update((next) => { next.window.start_minimized = checked; })}
              label="Start minimized to tray"
              hint="Start without showing the window; open it later from the tray/menu-bar icon."
            />
            {platform === "macos" && (
              <div className="settings-dock">
                <div className="settings-dock__row">
                  <SelectField
                    label="Show in Dock"
                    aria-describedby={dockHelpId}
                    value={draft.window.dock_visibility ?? "always"}
                    onChange={(event) => {
                      const mode = event.target.value;
                      update((next) => {
                        if (mode === "when_visible" || mode === "never") next.window.dock_visibility = mode;
                        else delete next.window.dock_visibility;
                      });
                    }}
                  >
                    <option value="always">Always</option>
                    <option value="when_visible">Only when the window is visible</option>
                    <option value="never">Never</option>
                  </SelectField>
                  <p id={dockHelpId} className="ui-field__hint settings-dock__description">{dockVisibilityHelp}</p>
                  <div className="settings-dock__help">
                    <ContextHelpPopover label="Show in Dock">
                      <p className="ui-field__hint">{dockVisibilityHelp}</p>
                    </ContextHelpPopover>
                  </div>
                </div>
              </div>
            )}
            <Switch
              checked={draft.connection.reconnect_on_network_change ?? true}
              onChange={(checked) => update((next) => {
                next.connection.reconnect_on_network_change = checked;
              })}
              label="Reconnect after a network interruption"
              hint="With a helper-based TUN connection, the core waits for your network to return and reconnects the selected profile. Disconnect stops retries."
            />
            <Switch
              checked={draft.connection.auto_recovery ?? true}
              onChange={(checked) => update((next) => {
                next.connection.auto_recovery = checked;
              })}
              label="Auto Recovery"
              hint="Finds and fixes known local connection problems and retries automatically. Before closing an app or stopping a service that uses the DNS port, Ordonnanz shows which one is holding it and explains the impact, including on network discovery; a stopped service is restored after disconnect."
            />
          </div>
          {!compact && <p className="ui-field__hint" role="note">
            You can manage background core behavior and reconnect on app launch on the Core page.
          </p>}
          {platform === "macos" && (
            <div className={compact ? "settings-previous-version" : "settings-fields"}>
              {compact ? <div className="ui-help-row">
                <strong>Previous Mac version</strong>
                <ContextHelp label="Previous Mac version"><p>{previousVersionHelp}</p></ContextHelp>
              </div> : <strong>Previous Mac version</strong>}
              <p className="ui-field__hint">
                {compact ? previousVersionStatus
                  : previousVersion === false ? "No previous version is stored." : previousVersionHelp}
              </p>
              {previousVersion !== false && (
                <div className="settings-backup-actions">
                  {confirmRemoval && <Button size="sm" onClick={() => setConfirmRemoval(false)}>Cancel</Button>}
                  <Button size="sm" variant="danger" onClick={() => {
                    if (!confirmRemoval) { setConfirmRemoval(true); return; }
                    setConfirmRemoval(false);
                    void previousMacVersion(true).then(setPreviousVersion)
                      .catch((failure) => setError(describeFailure(failure)));
                  }}>{confirmRemoval ? "Permanently delete archive" : "Delete previous version"}</Button>
                </div>
              )}
            </div>
          )}
                </Panel>
              ),
            },
            {
              id: "settings-language",
              label: "Language",
              shortcut: "settings.tab.language",
              content: (
                <Panel id="settings-language" title={t("settings.language")} guidance="Interface language and layout direction.">
          <div className="settings-fields">
            <SelectField
              label={t("settings.language")}
              shortcut="settings.language"
              value="en"
              onChange={() => update((next) => { next.locale.language = "en"; })}
            >
              <option value="en">English</option>
            </SelectField>
            <SelectField
              label={t("settings.direction")}
              shortcut="settings.direction"
              value={draft.locale.direction}
              onChange={(event) => update((next) => { next.locale.direction = event.target.value; })}
            >
              <option value="auto">{t("settings.auto")}</option>
              <option value="ltr">{t("settings.ltr")}</option>
              <option value="rtl">{t("settings.rtl")}</option>
            </SelectField>
                  </div>
                </Panel>
              ),
            },
            {
              id: "settings-native-surfaces",
              label: "macOS widgets & controls",
              shortcut: "settings.tab.native-surfaces",
              content: (
                <Panel
                  id="settings-native-surfaces"
                  title="macOS widgets & controls"
                  guidance={compact ? widgetControlsHelp
                    : "Choose what desktop widgets and Control Center controls connect to and how they behave."}
                >
          <div className="settings-fields">
            <SelectField
              label="Widget and control profile"
              value={draft.native_surfaces.target_profile}
              disabled={saving}
              onChange={(event) => update((next) => { next.native_surfaces.target_profile = event.target.value; })}
              hint="Widgets and controls connect this profile. Choose Active or last used profile to follow the profile selected in the app."
            >
              <option value="">Active or last used profile</option>
              {profiles.map((profile) => (
                <option key={profile.name} value={profile.name}>{profile.name}</option>
              ))}
              {draft.native_surfaces.target_profile
                && !profiles.some((profile) => profile.name === draft.native_surfaces.target_profile)
                && (
                  <option value={draft.native_surfaces.target_profile}>
                    {draft.native_surfaces.target_profile} (not currently found)
                  </option>
                )}
            </SelectField>
            <SelectField
              label="Widget refresh interval"
              value={draft.native_surfaces.refresh_minutes}
              disabled={saving}
              onChange={(event) => update((next) => { next.native_surfaces.refresh_minutes = Number(event.target.value); })}
              hint="While connected, ordonnanz samples traffic every second. This interval sets the next automatic widget check. macOS may delay it. Click the circular arrow on the widget to refresh without changing your VPN."
            >
              <option value={5}>Every 5 minutes</option>
              <option value={15}>Every 15 minutes</option>
              <option value={30}>Every 30 minutes</option>
              <option value={60}>Every 60 minutes</option>
            </SelectField>
            <SelectField
              label="Widget icon"
              value={draft.native_surfaces.widget_icon || "app"}
              disabled={saving}
              onChange={(event) => update((next) => { next.native_surfaces.widget_icon = event.target.value; })}
              hint="Icon shown in the widget's top-right corner. The default uses the app's workspace icon artwork; the macOS options use built-in system symbols. A custom image applies only to the widget; the app, Dock and menu-bar icons stay unchanged."
            >
              {WIDGET_ICON_OPTIONS.map((option) => (
                <option key={option.id} value={option.id}>{option.label}</option>
              ))}
            </SelectField>
          </div>
          {(draft.native_surfaces.widget_icon || "app") === "custom" && (
            <div className="settings-backup-actions">
              <Button size="sm" loading={widgetIconBusy} onClick={() => { void chooseCustomWidgetIcon(); }}>
                Choose custom widget image…
              </Button>
              {widgetIconNotice && (
                <p className="ui-field__hint" role="status">{widgetIconNotice}</p>
              )}
            </div>
          )}
          <Switch
            checked={draft.native_surfaces.allow_actions}
            onChange={(checked) => update((next) => { next.native_surfaces.allow_actions = checked; })}
            label="Allow Connect and Disconnect from widgets and controls"
            hint="When off, widgets and controls show status only and open ordonnanz instead of changing the connection."
          />
          <Switch
            checked={draft.native_surfaces.show_profile_name}
            onChange={(checked) => update((next) => { next.native_surfaces.show_profile_name = checked; })}
            label="Show profile name on widget"
            hint="When off, the widget shows only the connection status."
          />
          {!compact && <p className="ui-field__hint">{widgetControlsHelp}</p>}
                </Panel>
              ),
            },
            {
              id: "settings-connection-protection",
              label: "Connection protection",
              content: (
                <Panel id="settings-connection-protection" title="Connection protection"
                  guidance="Protect the system’s internet connection when the VPN is unavailable.">
                  <Switch
                    checked={draft.connection.private_direct ?? true}
                    onChange={(checked) => update((next) => {
                      if (checked && saved?.connection.private_direct === undefined) delete next.connection.private_direct;
                      else next.connection.private_direct = checked;
                    })}
                    disabled={saving}
                    label="Route private networks directly"
                    hint="Reach local devices and private hostnames outside the VPN. The firewall guard also permits built-in private IPv4/IPv6 networks automatically, so on-link LAN devices such as a router panel stay reachable. Turn this off to use your own routing rules. Save and reconnect to apply."
                  />
                  <Switch
                    checked={draft.connection.kill_switch ?? false}
                    onChange={(checked) => update((next) => {
                      if (!checked && saved?.connection.kill_switch === undefined) delete next.connection.kill_switch;
                      else next.connection.kill_switch = checked;
                    })}
                    disabled={saving || !killSwitchSupported || (!draft.connection.kill_switch && !killSwitchModeSupported)}
                    label="Kill switch"
                    hint="Blocks direct internet when the VPN is unavailable or disconnected. Turn it off and save to restore normal access while disconnected."
                  />
                  {compact ? protectionNotice && <p className="ui-field__hint" role="note">{protectionNotice}</p> : <p className="ui-field__hint">
                    {killSwitchSupported
                      ? "Use a helper-based TUN connection. Disconnect before changing protection, then select Save."
                      : "The running Core needs a compatible TUN helper for this control. Check Core and Permissions."}
                  </p>}
                </Panel>
              ),
            },
            {
              id: "settings-linux",
              label: "Linux desktop",
              shortcut: "settings.tab.linux",
              content: (
                <Panel
                  id="settings-linux"
                  title={t("settings.linuxDesktop")}
                  guidance="Linux connection protection and desktop compatibility."
                >
                  <Switch
                    checked={draft.connection.linux_networkmanager_connectivity_workaround}
                    onChange={(checked) => update((next) => {
                      next.connection.linux_networkmanager_connectivity_workaround = checked;
                    })}
                    label={t("settings.linuxNetworkManagerCompat")}
                    hint={t("settings.linuxNetworkManagerCompatHint")}
                  />
                  <p className="ui-field__hint" role="note">
                    {t("settings.linuxNetworkManagerCompatNote")}
                  </p>
                </Panel>
              ),
            },
            {
              id: "settings-backup",
              label: "Backup & restore",
              shortcut: "settings.tab.backup",
              content: (
                <Panel
                  id="settings-backup"
                  title={t("settings.backup")}
                  guidance="Portable settings backup with selected sections, optional secret inclusion and optional passphrase encryption."
                >
          <fieldset className="settings-backup-sections">
            <legend>Settings sections to include</legend>
            <div className="settings-backup-sections__grid">
              {availableBackupSections.map((key) => (
                <label key={key} className="settings-check">
                  <input
                    type="checkbox"
                    checked={backupSections.includes(key)}
                    onChange={() => toggleBackupSection(key)}
                  />
                  <span>{BACKUP_SECTION_LABELS[key]}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <Switch
            checked={includeBackupSecrets}
            onChange={(checked) => setIncludeBackupSecrets(checked)}
            label="Include secrets in backup"
            hint={compact ? `${backupSecretsHint} ${backupSecretsHelp}` : backupSecretsHint}
          />
          {compact ? includeBackupSecrets && !encryptBackup && (
            <p className="ui-field__hint" role="note">Anyone with this unencrypted backup can read its secrets.</p>
          ) : <p className="ui-field__hint" role="note">{backupSecretsHelp}</p>}
          <Switch
            checked={encryptBackup}
            onChange={(checked) => {
              setEncryptBackup(checked);
              setBackupPassphrase("");
              setBackupConfirmPassphrase("");
            }}
            label="Encrypt backup with a passphrase"
            hint="ChaCha20-Poly1305 with PBKDF2-HMAC-SHA256 (120000 iterations, random salt and nonce); the passphrase is never stored or logged."
          />
          {encryptBackup && (
            <div className="settings-backup-passphrases">
              <div className="ui-field">
                <label className="ui-field__label" htmlFor="backup-passphrase">Backup passphrase</label>
                <SecretInput
                  id="backup-passphrase"
                  label="Backup passphrase"
                  value={backupPassphrase}
                  onChange={setBackupPassphrase}
                  dir="ltr"
                  describedBy="backup-passphrase-hint"
                />
                <p id="backup-passphrase-hint" className="ui-field__hint">
                  {compact ? "At least 8 characters." : "At least 8 characters; required to restore the encrypted backup. Shown only locally, masked by default."}
                </p>
              </div>
              <div className="ui-field">
                <label className="ui-field__label" htmlFor="backup-passphrase-confirm">Confirm backup passphrase</label>
                <SecretInput
                  id="backup-passphrase-confirm"
                  label="Confirm backup passphrase"
                  value={backupConfirmPassphrase}
                  onChange={setBackupConfirmPassphrase}
                  dir="ltr"
                  describedBy={compact ? undefined : "backup-passphrase-confirm-hint"}
                />
                {!compact && <p id="backup-passphrase-confirm-hint" className="ui-field__hint">
                  Enter the same passphrase again.
                </p>}
              </div>
            </div>
          )}
          <div className="settings-backup-document ui-action-surface">
            <Field label="Restore passphrase (encrypted backups)" htmlFor="restore-passphrase"
              hint={compact ? "Enter the passphrase used to encrypt this backup. The app never stores or logs it."
                : "Required when the pasted backup has schema_version 2; never stored or logged."}>
              <SecretInput
                id="restore-passphrase"
                label="Restore passphrase"
                value={restorePassphrase}
                onChange={setRestorePassphrase}
                dir="ltr"
                describedBy={compact ? undefined : "restore-passphrase-hint"}
              />
            </Field>
            <TextAreaField
              label="Backup JSON"
              ltr
              rows={8}
              value={backupText}
              onChange={(event) => setBackupText(event.target.value)}
              hint="Schema 1 (plain) and schema 2 (encrypted) are validated atomically; only included sections are restored, and secrets not included in the backup keep your current local values."
            />
            <div className="ui-actions-end ui-action-footer" role="group" aria-label="Backup JSON actions">
              <Button shortcut="settings.backup-export" loading={backupBusy} onClick={exportBackup}>Export backup</Button>
              <Button shortcut="settings.backup-restore" variant="primary" loading={backupBusy} disabled={!backupText.trim()} onClick={restoreBackup}>
                Restore backup
              </Button>
            </div>
          </div>
                </Panel>
              ),
            },
            {
              id: "settings-security",
              label: t("pq.title"),
              content: (
                <Panel id="settings-security" title={t("pq.title")}>
                  <SecurityPolicyField
                    value={draft.security?.post_quantum_policy ?? "warn"}
                    disabled={saving}
                    onChange={(policy) => {
                      if (!policy) return;
                      setDraft((previous) => previous ? {
                        ...previous,
                        security: {
                          post_quantum_policy: policy,
                          dismissed_tips: previous.security?.dismissed_tips ?? [],
                        },
                      } : previous);
                    }}
                  />
                </Panel>
              ),
            },
            {
              id: "settings-tips",
              label: "Tips",
              shortcut: "settings.tab.tips",
              content: (
                <Panel
                  id="settings-tips"
                  title="Tips"
                  guidance="Restore individual security tips or reset the other tips for a page."
                >
          {SECURITY_TIPS.filter((tip) => saved?.security?.dismissed_tips.includes(tip.id)).map((tip) => (
            <div className="settings-tip-page" key={tip.id}>
              <div>
                <strong>{t(tip.section)}</strong>
                <p className="ui-field__hint">{t(tip.text)}</p>
              </div>
              <Button
                size="sm"
                aria-label={`${t("pq.restoreTip")} · ${t(tip.section)}`}
                disabled={saving}
                onClick={() => void restoreSecurityTip(tip.id)}
              >
                {t("pq.restoreTip")}
              </Button>
            </div>
          ))}
          {tipPages.map((page) => {
            const dismissedCount = page.tips.filter((tip) => dismissedTips.includes(tip.id)).length;
            const optionalTips = page.tips.filter((tip) => tip.optional);
            return (
              <div key={page.id} className="settings-tip-page">
                <div>
                  <strong>{page.label}</strong>
                  <p className="ui-field__hint">
                    {dismissedCount} of {page.tips.length} tips hidden on this page.
                  </p>
                </div>
                <Button
                  size="sm"
                  disabled={dismissedCount === 0}
                  onClick={() => resetTipsForPage(page.id, page.label)}
                >
                  Reset all {page.label} tips
                </Button>
                {optionalTips.length > 0 && (
                  <ul className="settings-tip-optional-list">
                    {optionalTips.map((tip) => {
                      const hidden = dismissedTips.includes(tip.id);
                      return (
                        <li key={tip.id} className="settings-tip-optional">
                          <div>
                            <strong>{tip.title}</strong>
                            <p className="ui-field__hint">
                              {hidden ? "Hidden after choosing Don't show again." : "Available in context."}
                            </p>
                          </div>
                          <div className="settings-tip-optional__actions">
                            <Badge tone={hidden ? "neutral" : "success"}>{hidden ? "Hidden" : "Available"}</Badge>
                            {hidden && (
                              <Button size="sm" onClick={() => resetSingleTip(tip.id, tip.title)}>
                                Show tip again
                              </Button>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            );
          })}
                </Panel>
              ),
            },
            {
              id: "settings-onboarding",
              label: "Onboarding",
              shortcut: "settings.tab.onboarding",
              content: (
                <Panel
                  id="settings-onboarding"
                  title="Guided onboarding"
                  guidance={compact ? `${onboardingStatusDetail} ${onboardingChecks}`
                    : "Step-by-step setup for the local service, connection modes and first connection. Run it again or skip the automatic prompt."}
                >
                  {compact ? (
                    <div className="settings-onboarding-compact ui-action-surface">
                      <strong>{onboardingStatusTitle}</strong>
                      {onboardingActions}
                    </div>
                  ) : <>
                    <div className="settings-onboarding-status">
                      <div>
                        <strong>{onboardingStatusTitle}</strong>
                        <p className="ui-field__hint">{onboardingStatusDetail}</p>
                      </div>
                      <StatusBadge status={onboardingState} />
                    </div>
                    <ContextHelp label="What onboarding checks"><p className="ui-field__hint" role="note">{onboardingChecks}</p></ContextHelp>
                    {onboardingActions}
                  </>}
                </Panel>
              ),
            },
          ].filter((tab) => sections.some((section) => section.id === tab.id))
            .map((tab) => ({ ...tab, ...(SETTINGS_TAB_META[tab.id] ?? {}) }))}
        />
      </div>

      {changesPending && (
        <footer className="ui-toolbar settings-save-bar ui-action-surface" aria-label="Settings changes">
          {settingsError}
          <strong>{saving ? "Saving changes…" : "Unsaved changes"}</strong>
          <div className="ui-actions-end">
            <Button shortcut="settings.reset" onClick={() => setConfirmReset(true)} disabled={saving}>
              {t("common.reset")}
            </Button>
            <Button
              variant="primary"
              shortcut="settings.save"
              loading={saving}
              disabled={!dirty || saving || shortcutConflicts.length > 0}
              onClick={save}
            >
              {t("common.save")}
            </Button>
          </div>
        </footer>
      )}

      <Dialog
        open={confirmReset}
        title="Reset all settings?"
        onClose={() => setConfirmReset(false)}
        footer={<DialogActions dismiss={
          <Button shortcut="settings.confirm-cancel" onClick={() => setConfirmReset(false)}>Cancel</Button>
        } actions={
          <Button shortcut="settings.confirm-reset" variant="danger" onClick={reset}>Reset settings</Button>
        } />}
      >
        <p>This restores every setting to defaults and may stop the local mixed proxy.</p>
      </Dialog>
    </div>
  );
};
