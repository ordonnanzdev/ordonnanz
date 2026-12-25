import { notify } from "../notifications";
import { useEffect, useMemo, useState } from "react";
import { SecretInput, SecretTextArea } from "../components/SecretInput";
import { TestUrlField } from "../components/TestUrlField";
import { CheckForUpdatesButton } from "../components/ReleaseUpdate";
import { useI18n } from "../i18n";
import { useDesktopLayout } from "../desktopLayout";
import {
  settingsApi,
  type CapabilityView,
  type TunPriority,
  type SettingsDocument,
  type SettingsResponse,
} from "../daemonApi";
import {
  coreConfigurePath,
  coreInstall,
  coreInstallStatus,
  coreRemovePath,
  coreUninstall,
  nativeExtensionStatus,
  nativeOpenSystemSettings,
  type CoreInstallStatus,
  type NativeExtensionStatus,
} from "../bridge/client";
import {
  connectionModeCapabilityIssue,
  connectionModeForPlatform,
  connectionModeOption,
  connectionModeOptionsForPlatform,
  nativeMacSetupIssue,
  nativeMacSetupReady,
} from "../connectionModes";
import { currentPlatform, type DesktopPlatform } from "../platform";
import {
  Button,
  ContextHelp,
  Dialog,
  DialogActions,
  ErrorBanner,
  LiveRegion,
  Field,
  Panel,
  SelectField,
  StatusBadge,
  Switch,
  Tabs,
  TextAreaField,
  TextField,
  Toolbar,
} from "../components/ui";
import { describeFailure } from "./SettingsScreen";

const defaultPriority: TunPriority = {
  order: "playback_upload_download",
  strength: "strong",
  normal_interval: 4,
};

const priorityOrders: Record<TunPriority["order"], string> = {
  playback_upload_download: "Playback → Upload → Download (default)",
  playback_download_upload: "Playback → Download → Upload",
  upload_playback_download: "Upload → Playback → Download",
  upload_download_playback: "Upload → Download → Playback",
  download_playback_upload: "Download → Playback → Upload",
  download_upload_playback: "Download → Upload → Playback",
};

function TunnelPriorityFields({ value, disabled, onChange }: {
  value: TunPriority;
  disabled: boolean;
  onChange: (priority: TunPriority) => void;
}) {
  return (
    <>
      <h3>Tunnel traffic priority</h3>
      <SelectField
        label="Priority order"
        value={value.order}
        disabled={disabled}
        onChange={(event) => onChange({ ...value, order: event.target.value as TunPriority["order"] })}
        hint="Choose what goes first when traffic competes. Put playback first for video, upload for sending files or download for receiving them."
      >
        {Object.entries(priorityOrders).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
      </SelectField>
      <div className="settings-fields">
        <SelectField
          label="Priority strength"
          value={value.strength}
          disabled={disabled}
          onChange={(event) => onChange({ ...value, strength: event.target.value as TunPriority["strength"] })}
          hint="Strong gives the first choice more turns. Equal rotates through the three groups in order. These settings do not reserve bandwidth."
        >
          <option value="strong">Strong (default)</option>
          <option value="moderate">Moderate</option>
          <option value="equal">Equal turns</option>
        </SelectField>
        <SelectField
          label="Ordinary traffic turn"
          value={value.normal_interval}
          disabled={disabled}
          onChange={(event) => onChange({ ...value, normal_interval: Number(event.target.value) as TunPriority["normal_interval"] })}
          hint="How many priority packets can go before a waiting ordinary reply. Choose a smaller number if browsing feels slow during transfers."
        >
          <option value={1}>After 1 packet</option>
          <option value={2}>After 2 packets</option>
          <option value={4}>After 4 packets (default)</option>
        </SelectField>
      </div>
    </>
  );
}

export const CORE_SECTION_BUTTONS = [
  { id: "core-install", label: "Install & PATH" },
  { id: "core-connection", label: "Connection" },
  { id: "core-limits", label: "Connection limits" },
  { id: "core-testing", label: "Testing defaults" },
  { id: "core-subscriptions", label: "Subscriptions" },
  { id: "core-logging", label: "Logging" },
  { id: "core-integrations", label: "Integrations" },
  { id: "core-behavior", label: "Core behavior" },
] as const;

const capabilityNote = (capabilities: CapabilityView[], key: string): CapabilityView | undefined =>
  capabilities.find((capability) => capability.key === key);

const platformLabel = (platform: string): string => {
  switch (platform) {
    case "macos":
      return "macOS";
    case "linux":
      return "Linux";
    case "windows":
      return "Windows";
    default:
      return platform;
  }
};

export interface CoreScreenProps {
  initial?: SettingsResponse;
  initialCoreStatus?: CoreInstallStatus;
  initialSection?: string;
  onSaved?: (response: SettingsResponse) => void;
  onOpenPermissions?: () => void;
}

export const CoreScreen = ({
  initial,
  initialCoreStatus,
  initialSection,
  onSaved,
  onOpenPermissions,
}: CoreScreenProps) => {
  const { t } = useI18n();
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const [saved, setSaved] = useState<SettingsDocument | null>(initial?.settings ?? null);
  const [draft, setDraft] = useState<SettingsDocument | null>(initial?.settings ?? null);
  const [capabilities, setCapabilities] = useState<CapabilityView[]>(initial?.capabilities ?? []);
  const [loading, setLoading] = useState(!initial);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [confirmUninstall, setConfirmUninstall] = useState(false);
  const [nativeStatus, setNativeStatus] = useState<NativeExtensionStatus | null>(null);
  const [coreStatus, setCoreStatus] = useState<CoreInstallStatus | null>(initialCoreStatus ?? null);
  const [coreLoading, setCoreLoading] = useState(!initialCoreStatus);
  const [coreBusy, setCoreBusy] = useState<string | null>(null);
  const [coreError, setCoreError] = useState<string | null>(null);
  const platform = currentPlatform();
  const isMac = platform === "macos";
  const modeOptions = connectionModeOptionsForPlatform(platform);
  const [activeSection, setActiveSection] = useState<string>(() =>
    typeof initialSection === "string" &&
    CORE_SECTION_BUTTONS.some((section) => section.id === initialSection)
      ? initialSection
      : CORE_SECTION_BUTTONS[0].id,
  );

  useEffect(() => {
    if (initial) return;
    let alive = true;
    settingsApi
      .get()
      .then((response) => {
        if (!alive) return;
        setSaved(response.settings);
        setDraft(response.settings);
        setCapabilities(response.capabilities);
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [initial]);

  useEffect(() => {
    if (!isMac) return;
    let alive = true;
    const loadNativeStatus = () => {
      nativeExtensionStatus()
        .then((next) => {
          if (alive) setNativeStatus(next);
        })
        .catch(() => {
          if (alive) {
            setNativeStatus({
              code: 4,
              state: "failed",
              message: "Cannot check native macOS VPN setup from this host.",
            });
          }
        });
    };
    loadNativeStatus();
    const timer = window.setInterval(loadNativeStatus, 3000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [isMac]);

  const refreshCoreStatus = () => {
    setCoreLoading(true);
    setCoreError(null);
    coreInstallStatus()
      .then((status) => setCoreStatus(status))
      .catch((failure) => setCoreError(describeFailure(failure)))
      .finally(() => setCoreLoading(false));
  };

  useEffect(() => {
    if (initialCoreStatus) return;
    let alive = true;
    coreInstallStatus()
      .then((status) => {
        if (alive) setCoreStatus(status);
      })
      .catch((failure) => {
        if (alive) setCoreError(describeFailure(failure));
      })
      .finally(() => {
        if (alive) setCoreLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [initialCoreStatus]);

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

  const save = async () => {
    if (!draft) return;
    if (draft.connection.mode === "native" && isMac && !nativeMacSetupReady(isMac, nativeStatus)) {
      setError(
        nativeMacSetupIssue(isMac, nativeStatus) ??
          "Complete native macOS VPN setup on the Permissions page first.",
      );
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const response = await settingsApi.update(draft);
      setSaved(response.settings);
      setDraft(response.settings);
      setCapabilities(response.capabilities);
      onSaved?.(response);
      notify("Core settings saved.");
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setSaving(false);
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
      setCapabilities(response.capabilities);
      onSaved?.(response);
      notify("Core settings reset to defaults.");
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setSaving(false);
    }
  };

  const runInstall = async () => {
    if (coreBusy) return;
    setCoreBusy("install");
    setCoreError(null);
    try {
      const status = await coreInstall();
      setCoreStatus(status);
      notify(
        status.installed
          ? "Core binaries, manual pages and documentation installed for this user."
          : "Core installation finished, but some files are still missing.",
      );
    } catch (failure) {
      setCoreError(describeFailure(failure));
    } finally {
      setCoreBusy(null);
    }
  };

  const runUninstall = async () => {
    if (coreBusy) return;
    setCoreBusy("uninstall");
    setCoreError(null);
    try {
      const status = await coreUninstall();
      setCoreStatus(status);
      setConfirmUninstall(false);
      notify("Per-user core removed. Open a new terminal to pick up PATH changes.");
    } catch (failure) {
      setCoreError(describeFailure(failure));
      const status = await coreInstallStatus().catch(() => null);
      if (status) setCoreStatus(status);
    } finally {
      setCoreBusy(null);
    }
  };

  const updatePath = async (targetId: string, remove: boolean) => {
    if (coreBusy) return;
    setCoreBusy(`path:${targetId}`);
    setCoreError(null);
    try {
      const status = await (remove ? coreRemovePath(targetId) : coreConfigurePath(targetId));
      setCoreStatus(status);
      notify(remove ? "Ordonnanz PATH entry removed. Open a new terminal for the change."
        : "PATH updated. Open a new terminal to use the core commands.");
    } catch (failure) {
      setCoreError(describeFailure(failure));
    } finally {
      setCoreBusy(null);
    }
  };

  if (loading) {
    return (
      <Panel title="Core">
        <p role="status">Loading core settings…</p>
      </Panel>
    );
  }
  if (!draft) {
    return (
      <Panel title="Core">
        {error && <ErrorBanner message={error} />}
      </Panel>
    );
  }

  const systemProxyCap = capabilityNote(capabilities, "connection.system_proxy");
  const {
    tun_tcp_buffer_kib: bufferKiB,
    tun_tcp_queue_chunks: queueChunks,
    tun_poll_interval_ms: pollMs,
    tun_adaptive_jitter: adaptiveJitter,
    tun_stream_buffer_mib: streamMiB,
    tun_priority: priority,
  } = draft.connection;
  const priorityIsDefault = !priority || (
    priority.order === defaultPriority.order &&
    priority.strength === defaultPriority.strength &&
    priority.normal_interval === defaultPriority.normal_interval
  );
  const supportsStreaming = adaptiveJitter !== undefined && streamMiB !== undefined;
  const remoteBindCap = capabilityNote(capabilities, "integrations.remote_bind");
  const tunCap = capabilityNote(capabilities, "connection.tun");
  const dnsTimeout = isMac ? draft.connection.macos_tun_dns_timeout_secs : undefined;
  const nativeSetupReady = nativeMacSetupReady(isMac, nativeStatus);
  const nativeSetupIssue = nativeMacSetupIssue(isMac, nativeStatus);
  const showNativeSetupTip =
    isMac &&
    draft.connection.mode === "native" &&
    nativeStatus !== null &&
    !nativeSetupReady &&
    nativeSetupIssue !== null;
  const displayConnectionMode = connectionModeForPlatform(
    draft.connection.mode,
    platform,
  );
  const currentModeIssue =
    connectionModeCapabilityIssue(displayConnectionMode, capabilities) ??
    (displayConnectionMode === "native" && isMac && !nativeSetupReady
      ? "Native macOS VPN setup is required before selecting this mode."
      : null);
  const serviceChoices = ["dns", "stun", "canary", "latency", "exit_ip", "services"];
  const corePlatform: DesktopPlatform =
    coreStatus?.platform === "macos" ||
    coreStatus?.platform === "linux" ||
    coreStatus?.platform === "windows"
      ? coreStatus.platform
      : platform;
  const windowsPaths = corePlatform === "windows";
  const pathTargets = coreStatus
    ? coreStatus.path_targets.filter(
        (target) => (target.id === "windows") === windowsPaths,
      )
    : [];

  return (
    <div className="settings-screen core-screen">
      {error && (
        <ErrorBanner
          message={error}
          action={<Button size="sm" shortcut="core.dismiss" onClick={() => setError(null)}>Dismiss</Button>}
        />
      )}
      <LiveRegion message={saving ? "Saving changes…" : dirty ? "Unsaved changes" : ""} />
      <Toolbar
        className="settings-toolbar"
        label="Core settings"
        actions={<>
          <Button shortcut="core.reset" onClick={() => setConfirmReset(true)} disabled={saving}>
            {t("common.reset")}
          </Button>
          <Button shortcut="core.save" variant="primary" loading={saving} disabled={!dirty || saving} onClick={save}>
            {t("common.save")}
          </Button>
        </>}
      >
        <div className={compact ? "ui-help-row" : "settings-toolbar__intro"}>
        <strong>Core settings</strong>
        <ContextHelp label="About core settings">
          <p className="ui-field__hint">
            Install the core and configure daemon-backed connection, testing, subscription, logging and integration defaults. Changes are validated by the daemon before they become active.
          </p>
        </ContextHelp>
        {!compact && (
          <p className="ui-field__hint">
            Install the core and configure daemon-backed connection, testing, subscription, logging and integration defaults. Changes are validated before they become active.
          </p>
        )}
        </div>
      </Toolbar>

      <div className="settings-tabs">
        <Tabs
          ariaLabel="Core sections"
          orientation="vertical"
          active={activeSection}
          onChange={setActiveSection}
          keepMounted
          tabs={[
            {
              id: "core-install",
              label: "Install & PATH",
              group: "Runtime",
              icon: "download",
              shortcut: "core.tab.install",
              content: (
                <div className="core-panel-stack">
                  <Panel
                    id="core-install"
                    title="Core installation"
                    guidance={compact
                      ? "Installs the daemon, CLI, server, helpers and documentation for your account using bundled files."
                      : "Install the core daemon, CLI, server and MCP helper plus manual pages and complete documentation for this user. Installation copies files only for your account and never downloads anything."}
                    actions={
                      coreStatus ? (
                        <StatusBadge status={coreStatus.installed ? "supported" : "unavailable"} />
                      ) : undefined
                    }
                  >
                    {coreError && (
                      <ErrorBanner
                        message={coreError}
                        action={
                          <Button size="sm" shortcut="core.status-refresh" onClick={refreshCoreStatus} loading={coreLoading}>
                            Retry
                          </Button>
                        }
                      />
                    )}
                    {coreLoading && !coreStatus && (
                      <p role="status">Checking core installation…</p>
                    )}
                    {coreStatus && (
                      <>
                        <p>
                          {coreStatus.installed
                            ? "The core is installed for this user."
                            : coreStatus.can_install
                              ? "The bundled core is ready to install."
                              : "The bundled core binaries could not be found."}
                        </p>
                        <div className="core-install-overview">
                          <section className="core-install-card" aria-label="Installation paths">
                            <h4>Installation paths</h4>
                            <div className="core-install-locations">
                              <div>
                                <span className="core-install-label">Platform</span>
                                <span>{platformLabel(coreStatus.platform)}</span>
                              </div>
                              <div>
                                <span className="core-install-label">Binaries</span>
                                <code className="core-path-code" dir="ltr">{coreStatus.binaries_dir}</code>
                              </div>
                              <div>
                                <span className="core-install-label">Manual pages</span>
                                <code className="core-path-code" dir="ltr">{coreStatus.man_dir}</code>
                              </div>
                              <div>
                                <span className="core-install-label">Documentation</span>
                                <code className="core-path-code" dir="ltr">{coreStatus.docs_dir}</code>
                              </div>
                            </div>
                          </section>
                          <section className="core-install-card" aria-label="Installed components">
                            <h4>Installed components and documentation</h4>
                            <ul className="core-binary-list" aria-label="Core binaries">
                              {coreStatus.binaries.map((binary) => (
                                <li key={binary.name}>
                                  <StatusBadge status={binary.installed ? "installed" : "missing"} />
                                  <strong dir="ltr">{binary.name}</strong>
                                  <code className="core-path-code" dir="ltr">{binary.path}</code>
                                </li>
                              ))}
                            </ul>
                            <p className="ui-field__hint">
                              Manual pages: {coreStatus.man_pages_installed ? "installed" : "not installed"}
                              {" "}({coreStatus.man_pages.length}) · Documentation:{" "}
                              {coreStatus.docs_installed ? "installed" : "not installed"} ({coreStatus.doc_count} pages)
                              {coreStatus.source_dir && (
                                <>
                                  {" "}· Source: <code dir="ltr">{coreStatus.source_dir}</code>
                                </>
                              )}
                            </p>
                          </section>
                        </div>
                        {!coreStatus.can_install && coreStatus.source_missing.length > 0 && (
                          <p className="ui-field__error" role="alert">
                            Missing source binaries: {coreStatus.source_missing.join(", ")}.
                            Build the workspace core or install the desktop package that ships
                            its bundled core, then retry.
                          </p>
                        )}
                        <div dir="ltr" className={compact ? "ui-action-footer" : undefined}>
                          <DialogActions dismiss={
                            <>
                              {(coreStatus.can_uninstall ?? coreStatus.binaries.some((binary) => binary.installed)) && (
                                <Button variant="secondary" disabled={coreBusy !== null} onClick={() => {
                                  setCoreError(null);
                                  setConfirmUninstall(true);
                                }}>
                                  Uninstall core
                                </Button>
                              )}
                              {coreStatus.installed && !coreStatus.path_configured && (
                                <Button
                                  variant="ghost"
                                  shortcut="core.status-refresh"
                                  loading={coreLoading}
                                  onClick={refreshCoreStatus}
                                >
                                  Refresh status
                                </Button>
                              )}
                            </>
                          } actions={
                            <Button
                              variant="primary"
                              shortcut="core.install"
                              loading={coreBusy === "install"}
                              disabled={!coreStatus.can_install || coreBusy !== null}
                              onClick={() => { void runInstall(); }}
                            >
                              {coreStatus.installed ? "Reinstall / update core" : "Install core"}
                            </Button>
                          } />
                        </div>
                        {!coreStatus.installed && (
                          <p className="ui-field__hint">
                            After installing the core, the PATH option appears here so you can{" "}
                            {windowsPaths
                              ? "add the core commands to your Windows user environment PATH."
                              : "add the core commands to your zsh or bash shell profile."}
                          </p>
                        )}
                      </>
                    )}
                  </Panel>
                  {coreStatus && (coreStatus.installed || pathTargets.some((target) => target.can_remove)) && (
                    <Panel
                      id="core-path"
                      title="Add core to PATH"
                      guidance={
                        compact
                          ? `Add ${coreStatus.path_entry} to PATH to run the core from a new terminal. Existing terminals keep their old PATH.`
                          : windowsPaths
                          ? "Expose the installed core commands to new terminals through your Windows user environment PATH."
                          : "Expose the installed core commands to terminal sessions for the shells available on this platform."
                      }
                    >
                      {!compact && <p className="ui-field__hint" role="note">
                        The core is installed at{" "}
                        <code className="core-path-code" dir="ltr">{coreStatus.path_entry}</code>.
                        {windowsPaths ? (
                          <>
                            {" "}Add it to your Windows user environment PATH to run{" "}
                          </>
                        ) : (
                          <>
                            {" "}Add it to the shell profile you use (zsh or bash) to run{" "}
                          </>
                        )}
                        <code dir="ltr">ordonnanz</code>,{" "}
                        <code dir="ltr">ordonnanzd</code> and the manual pages by name.
                      </p>}
                      <ul className="core-path-list">
                        {pathTargets.map((target) => (
                          <li key={target.id} className="core-path-target">
                            <div className="core-path-target__info">
                              <strong>
                                {target.id === "windows"
                                  ? "Windows user environment (PATH)"
                                  : `${target.label} shell profile`}
                              </strong>
                              <code className="core-path-code" dir="ltr">{target.file}</code>
                            </div>
                            <div className="core-path-target__actions" dir="ltr">
                              <StatusBadge status={target.configured ? "configured" : "not configured"} />
                              {target.can_remove && (
                                <Button size="sm" loading={coreBusy === `path:${target.id}`}
                                  disabled={coreBusy !== null}
                                  aria-label={`Remove from PATH (${target.id === "windows" ? "Windows" : target.label})`}
                                  onClick={() => { void updatePath(target.id, true); }}>
                                  Remove from PATH
                                </Button>
                              )}
                              {target.configured ? (
                                <span className="ui-field__hint">Already in PATH</span>
                              ) : coreStatus.installed && !target.can_remove && (
                                <Button size="sm" loading={coreBusy === `path:${target.id}`}
                                  disabled={coreBusy !== null} onClick={() => { void updatePath(target.id, false); }}>
                                  Add to PATH ({target.id === "windows" ? "Windows" : target.label})
                                </Button>
                              )}
                            </div>
                          </li>
                        ))}
                      </ul>
                      {compact ? <p className="ui-field__hint">
                        {pathTargets.length ? "Open a new terminal after changing PATH." : "No PATH targets reported."}
                      </p> : <p className="ui-field__hint">
                        After changing PATH, open a new terminal window. Existing terminals keep the
                        old PATH until they are restarted.{" "}
                        {windowsPaths
                          ? "The installer updates only the HKCU user PATH environment variable and preserves other entries."
                          : "The app adds or removes only its marked Ordonnanz block. If you added the directory yourself, edit that line in your shell profile."}
                      </p>}
                    </Panel>
                  )}
                </div>
              ),
            },
            {
              id: "core-connection",
              label: "Connection",
              group: "Runtime",
              icon: "network",
              shortcut: "core.tab.connection",
              content: (
                <Panel
                  id="core-connection"
                  title={t("settings.connection")}
                  guidance="Tunnel or system-proxy mode and local listener options for the daemon core."
                >
                  {tunCap && (
                    <p className="settings-capability" data-supported={String(tunCap.supported)}>
                      <StatusBadge status={tunCap.supported ? "supported" : "unimplemented"} />
                      {tunCap.detail}
                    </p>
                  )}
                  {systemProxyCap && (
                    <p className="settings-capability" data-supported={String(systemProxyCap.supported)}>
                      <StatusBadge status={systemProxyCap.supported ? "supported" : "unimplemented"} />
                      {systemProxyCap.detail}
                    </p>
                  )}
                  {currentModeIssue && (
                    <p className="ui-field__error" role="alert">
                      {currentModeIssue}
                    </p>
                  )}
                  {showNativeSetupTip && nativeSetupIssue && (
                    <div className="connection-tip connection-tip--warning" role="note">
                      <div className="connection-tip__body">
                        <strong>Native macOS VPN profile (TUN) is disabled until setup is complete</strong>
                        <p className="ui-field__hint connection-tip__text">
                          {nativeSetupIssue}
                        </p>
                      </div>
                      {onOpenPermissions && (
                        <Button size="sm" onClick={onOpenPermissions}>
                          Open Permissions
                        </Button>
                      )}
                      {nativeStatus?.state === "needs_approval" && (
                        <Button
                          size="sm"
                          onClick={() => {
                            void nativeOpenSystemSettings().catch(() => undefined);
                          }}
                        >
                          Open System Settings
                        </Button>
                      )}
                    </div>
                  )}
                  <div className="settings-fields">
                    <SelectField
                      label={t("connection.mode")}
                      shortcut="core.mode"
                      value={displayConnectionMode}
                      disabled={saving}
                      onChange={(event) => update((next) => { next.connection.mode = event.target.value; })}
                      hint={connectionModeOption(displayConnectionMode).description}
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
                    <TextField
                      label="Local proxy port"
                      shortcut="core.proxy-port"
                      type="number"
                      min={1024}
                      max={65535}
                      value={draft.connection.proxy_port}
                      onChange={(event) => update((next) => { next.connection.proxy_port = Number(event.target.value); })}
                      hint="Used by the local mixed HTTP/SOCKS5 inbound in system-proxy, local-proxy and combined modes."
                    />
                    <TextField
                      label="Tunnel MTU"
                      shortcut="core.mtu"
                      type="number"
                      min={576}
                      max={9000}
                      value={draft.connection.mtu}
                      onChange={(event) => update((next) => { next.connection.mtu = Number(event.target.value); })}
                    />
                    <SelectField
                      label="IPv6 policy"
                      shortcut="core.ipv6"
                      value={draft.connection.ipv6_policy}
                      onChange={(event) => update((next) => { next.connection.ipv6_policy = event.target.value; })}
                    >
                      <option value="block">Block IPv6</option>
                      <option value="tunnel">Route through tunnel</option>
                      <option value="direct">Direct</option>
                    </SelectField>
                    {platform === "windows" && (
                      <TextAreaField
                        label="Windows OS bypass prefixes"
                        rows={3}
                        value={(draft.connection.windows_bypass_prefixes ?? []).join("\n")}
                        onChange={(event) =>
                          update((next) => {
                            next.connection.windows_bypass_prefixes = event.target.value
                              .split(/\r?\n/)
                              .map((line) => line.trim())
                              .filter((line) => line.length > 0);
                          })
                        }
                        essentialHint hint="Optional, off by default. Add non-private IPv4 or IPv6 CIDRs that must bypass the tunnel, one per line. Private IPv4/IPv6 networks are permitted automatically when Route private networks directly is on. Bypassed traffic goes outside the tunnel, is not captured and does not appear in the flow ledger; large lists can slow route changes."
                      />
                    )}
                  </div>
                  {platform === "windows" && (
                    <Switch
                      checked={draft.connection.strict_route ?? true}
                      onChange={(checked) => update((next) => { next.connection.strict_route = checked; })}
                      label="Strict route (block off-tunnel DNS and DNS-over-TLS)"
                      essentialHint hint="On by default. Blocks non-permitted outbound port 53 and 853 traffic outside loopback and ordonnanz paths. Turning it off is explicit and may allow DNS leaks to bypass the tunnel; DNS-over-HTTPS on port 443 is not covered by this rule."
                    />
                  )}
                  <Switch
                    checked={draft.connection.allow_lan}
                    onChange={(checked) => update((next) => { next.connection.allow_lan = checked; })}
                    shortcut="core.allow-lan"
                    label="Allow LAN clients to use the local proxy"
                    essentialHint hint="Binds the local proxy on 0.0.0.0 instead of loopback."
                  />
                  <Switch
                    checked={draft.connection.allow_insecure_tls}
                    onChange={(checked) => update((next) => { next.connection.allow_insecure_tls = checked; })}
                    shortcut="core.insecure-tls"
                    label="Allow insecure TLS where a profile explicitly permits it"
                    essentialHint hint="Only stored preference; certificate validation stays enforced unless the profile opts in."
                  />
                </Panel>
              ),
            },
            {
              id: "core-limits",
              label: "Connection limits",
              group: "Runtime",
              icon: "gauge",
              shortcut: "core.tab.limits",
              content: (
                <Panel
                  id="core-limits"
                  title="Connection limits"
                  guidance="Set memory use for local proxy transfers and tune tunnel performance. Raise the budget if pages wait during downloads; lower it to save buffer memory. Socket and protocol memory are separate."
                >
                  <div className="settings-fields">
                    <TextField
                      label="Proxy buffer budget (8 KiB units)"
                      shortcut="core.max-connections"
                      type="number"
                      min={1}
                      max={4096}
                      value={draft.connection.max_connections ?? 384}
                      onChange={(event) => update((next) => { next.connection.max_connections = Number(event.target.value); })}
                      hint={compact ? "Default 384 units (3 MiB). Raise the budget if new connections wait during downloads, or lower it to save memory. Save to apply."
                        : "Default 384 units (3 MiB). Each connection starts with 4 KiB of read buffers. Busy transfers can use more. New connections wait when the budget is full."}
                    />
                  </div>
                  <h3>Advanced tunnel settings</h3>
                  {bufferKiB === undefined || queueChunks === undefined || pollMs === undefined ? (
                    <p className="ui-field__hint">Update the core to tune tunnel memory and CPU usage.</p>
                  ) : (
                    <>
                      <p className="ui-field__hint">
                        Save and reconnect to apply these settings to TUN traffic. Proxy-only connections are unaffected.
                      </p>
                      <div className="settings-fields">
                        <SelectField
                          label="TCP buffer per direction"
                          value={bufferKiB}
                          disabled={saving}
                          onChange={(event) => update((next) => { next.connection.tun_tcp_buffer_kib = Number(event.target.value); })}
                          hint="Each connection has two buffers. Smaller buffers save memory but can slow large transfers."
                        >
                          <option value={16}>16 KiB</option>
                          <option value={32}>32 KiB</option>
                          <option value={64}>64 KiB (default)</option>
                        </SelectField>
                        <SelectField
                          label="TCP queue depth"
                          value={queueChunks}
                          disabled={saving}
                          onChange={(event) => update((next) => { next.connection.tun_tcp_queue_chunks = Number(event.target.value); })}
                          hint="Fewer chunks per direction limit memory during bursts. A full queue pauses the sender until the receiver catches up."
                        >
                          <option value={4}>4 chunks</option>
                          <option value={8}>8 chunks</option>
                          <option value={16}>16 chunks</option>
                          <option value={32}>32 chunks (default)</option>
                        </SelectField>
                        {supportsStreaming && (
                          <>
                            <SelectField
                              label="Network jitter management"
                              value={adaptiveJitter ? "adaptive" : "fixed"}
                              disabled={saving}
                              onChange={(event) => update((next) => {
                                next.connection.tun_adaptive_jitter = event.target.value === "adaptive";
                              })}
                              hint="Adaptive adjusts to uneven arrival times for TCP and UDP. Use fixed thresholds to compare playback on a stable connection."
                            >
                              <option value="adaptive">Adaptive (default)</option>
                              <option value="fixed">Fixed thresholds</option>
                            </SelectField>
                            <SelectField
                              label="Shared TCP streaming buffer"
                              value={streamMiB}
                              disabled={saving}
                              onChange={(event) => update((next) => {
                                next.connection.tun_stream_buffer_mib = Number(event.target.value);
                              })}
                              hint="Extra memory shared by downloads when their queues fill. Raise it for several busy streams or turn it off to use only the base queues."
                            >
                              <option value={0}>Off</option>
                              <option value={1}>1 MiB</option>
                              <option value={4}>4 MiB (default)</option>
                              <option value={8}>8 MiB</option>
                              <option value={16}>16 MiB</option>
                            </SelectField>
                          </>
                        )}
                        <SelectField
                          label="Tunnel polling interval"
                          value={pollMs}
                          disabled={saving}
                          onChange={(event) => update((next) => { next.connection.tun_poll_interval_ms = Number(event.target.value); })}
                          hint="Controls how often the tunnel checks timers and inactive connections. Longer intervals wake the CPU less often."
                        >
                          <option value={5}>5 ms</option>
                          <option value={10}>10 ms (default)</option>
                          <option value={20}>20 ms</option>
                        </SelectField>
                        {dnsTimeout !== undefined && (
                          <SelectField
                            label="TUN DNS timeout"
                            value={dnsTimeout}
                            disabled={saving}
                            onChange={(event) => update((next) => {
                              next.connection.macos_tun_dns_timeout_secs = Number(event.target.value);
                            })}
                            hint={`For helper-based TUN, allow this long per DNS server and for the initial TCP connection. Startup checks example.com through the local resolver for up to ${2 * dnsTimeout + 1} seconds. Shorter waits speed up fallback but may reject slow connections.`}
                          >
                            <option value={3}>3 seconds</option>
                            <option value={5}>5 seconds (default)</option>
                            <option value={10}>10 seconds</option>
                            <option value={15}>15 seconds</option>
                          </SelectField>
                        )}
                      </div>
                      <p className="ui-field__hint" aria-live="polite">
                        Each TCP connection starts with up to {2 * bufferKiB} KiB of socket buffers and room for{" "}
                        {queueChunks * (16 + 8)} KiB of queued data.{" "}
                        {supportsStreaming && (streamMiB === 0
                          ? "Extra TCP buffering is off."
                          : `Each download can borrow up to ${queueChunks * (adaptiveJitter ? 16 : 8)} KiB more from the shared ${streamMiB} MiB pool.`)}
                        {" "}Queues fill on demand.
                      </p>
                      {priority && (
                        <TunnelPriorityFields
                          value={priority}
                          disabled={saving}
                          onChange={(value) => update((next) => { next.connection.tun_priority = value; })}
                        />
                      )}
                      <Button
                        disabled={saving || (priorityIsDefault && bufferKiB === 64 && queueChunks === 32 && pollMs === 10 &&
                          (!supportsStreaming || (adaptiveJitter && streamMiB === 4)) &&
                          (dnsTimeout === undefined || dnsTimeout === 5))}
                        onClick={() => update((next) => {
                          next.connection.tun_tcp_buffer_kib = 64;
                          next.connection.tun_tcp_queue_chunks = 32;
                          next.connection.tun_poll_interval_ms = 10;
                          if (supportsStreaming) {
                            next.connection.tun_adaptive_jitter = true;
                            next.connection.tun_stream_buffer_mib = 4;
                          }
                          if (priority) next.connection.tun_priority = { ...defaultPriority };
                          if (dnsTimeout !== undefined) next.connection.macos_tun_dns_timeout_secs = 5;
                        })}
                      >
                        Restore tunnel defaults
                      </Button>
                    </>
                  )}
                </Panel>
              ),
            },
            {
              id: "core-testing",
              label: "Testing defaults",
              group: "Defaults",
              icon: "activity",
              shortcut: "core.tab.testing",
              content: (
                <Panel
                  id="core-testing"
                  title="Testing defaults"
                  guidance="Used by network test jobs and latency checks run by the daemon."
                >
                  <TestUrlField
                    label="Test URL"
                    value={draft.testing.url}
                    onChange={(value) => update((next) => { next.testing.url = value; })}
                    hint="URL tests request this page through the profile. HTTPS also verifies the site certificate."
                  />
                  <div className="settings-fields">
                    <TextField
                      label="Timeout seconds"
                      type="number"
                      min={1}
                      max={120}
                      value={draft.testing.timeout_secs}
                      onChange={(event) => update((next) => { next.testing.timeout_secs = Number(event.target.value); })}
                    />
                    <TextField
                      label="Concurrency"
                      type="number"
                      min={1}
                      max={32}
                      value={draft.testing.concurrency}
                      onChange={(event) => update((next) => { next.testing.concurrency = Number(event.target.value); })}
                    />
                  </div>
                  <Field label="Service checks">
                    <div className="settings-checks">
                      {serviceChoices.map((service) => {
                        const checked = draft.testing.service_checks.includes(service);
                        return (
                          <label key={service} className="settings-check">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(event) =>
                                update((next) => {
                                  next.testing.service_checks = event.target.checked
                                    ? [...next.testing.service_checks, service]
                                    : next.testing.service_checks.filter((item) => item !== service);
                                })
                              }
                            />
                            <span>{service}</span>
                          </label>
                        );
                      })}
                    </div>
                  </Field>
                </Panel>
              ),
            },
            {
              id: "core-subscriptions",
              label: "Subscriptions",
              group: "Defaults",
              icon: "layers",
              shortcut: "core.tab.subscriptions",
              content: (
                <Panel
                  id="core-subscriptions"
                  title={t("settings.subscriptions")}
                  guidance="Defaults for new subscription providers used by the daemon."
                >
                  <div className="settings-fields">
                    <TextField
                      label="Default interval seconds"
                      type="number"
                      min={60}
                      max={604800}
                      value={draft.subscriptions.interval_secs}
                      onChange={(event) => update((next) => { next.subscriptions.interval_secs = Number(event.target.value); })}
                    />
                    <div className="ui-field">
                      <label className="ui-field__label" htmlFor="core-subscriptions-hwid">HWID</label>
                      <SecretInput
                        id="core-subscriptions-hwid"
                        label="HWID"
                        value={draft.subscriptions.hwid}
                        onChange={(value) => update((next) => { next.subscriptions.hwid = value; })}
                        dir="ltr"
                        describedBy="core-subscriptions-hwid-hint"
                      />
                      <p id="core-subscriptions-hwid-hint" className="ui-field__hint">
                        Masked by default with its own eye control; never logged. Included in backups only when you turn on Include secrets in backup.
                      </p>
                    </div>
                  </div>
                  <div className="ui-field">
                    <label className="ui-field__label" htmlFor="core-subscriptions-custom-params">
                      Custom provider parameters (JSON)
                    </label>
                    <SecretTextArea
                      id="core-subscriptions-custom-params"
                      label="Custom provider parameters"
                      rows={3}
                      dir="ltr"
                      describedBy="core-subscriptions-custom-params-hint"
                      value={JSON.stringify(draft.subscriptions.custom_params, null, 2)}
                      onChange={(value) => {
                        try {
                          const parsed = JSON.parse(value) as Record<string, string>;
                          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                            update((next) => { next.subscriptions.custom_params = parsed; });
                          }
                        } catch {
                          // Keep the previous valid object while the user is typing.
                        }
                      }}
                    />
                    <p id="core-subscriptions-custom-params-hint" className="ui-field__hint">
                      Masked by default; use the eye control to reveal and edit locally. Never logged; included in backups only when Include secrets in backup is on.
                    </p>
                  </div>
                </Panel>
              ),
            },
            {
              id: "core-logging",
              label: "Logging",
              group: "Defaults",
              icon: "list",
              shortcut: "core.tab.logging",
              content: (
                <Panel
                  id="core-logging"
                  title={t("settings.logging")}
                  guidance="Log stream filtering and retention for the daemon core."
                >
                  <div className="settings-fields">
                    <SelectField
                      label="Log level"
                      shortcut="core.log-level"
                      value={draft.logging.level}
                      onChange={(event) => update((next) => { next.logging.level = event.target.value; })}
                    >
                      {["trace", "debug", "info", "warn", "error"].map((level) => (
                        <option key={level} value={level}>{level.toUpperCase()}</option>
                      ))}
                    </SelectField>
                    <TextField
                      label="Hide lines matching"
                      ltr
                      value={draft.logging.hide_lines}
                      onChange={(event) => update((next) => { next.logging.hide_lines = event.target.value; })}
                    />
                  </div>
                  <TextField
                    label="Maximum retained lines"
                    type="number"
                    min={100}
                    max={100000}
                    value={draft.logging.max_lines}
                    onChange={(event) => update((next) => { next.logging.max_lines = Number(event.target.value); })}
                  />
                </Panel>
              ),
            },
            {
              id: "core-integrations",
              label: "Integrations",
              group: "System",
              icon: "waypoints",
              shortcut: "core.tab.integrations",
              content: (
                <Panel
                  id="core-integrations"
                  title={t("settings.integrations")}
                  guidance="Local control API metadata, update channel and automatic update checks."
                >
                  {remoteBindCap && (
                    <p className="settings-capability" data-supported={String(remoteBindCap.supported)}>
                      <StatusBadge status={remoteBindCap.supported ? "supported" : "unimplemented"} />
                      {remoteBindCap.detail}
                    </p>
                  )}
                  <div className="settings-fields">
                    <TextField
                      label="API port metadata"
                      type="number"
                      min={1024}
                      max={65535}
                      value={draft.integrations.api_port}
                      onChange={(event) => update((next) => { next.integrations.api_port = Number(event.target.value); })}
                    />
                    <TextField
                      label="API path prefix"
                      ltr
                      value={draft.integrations.api_path}
                      onChange={(event) => update((next) => { next.integrations.api_path = event.target.value; })}
                    />
                    <SelectField
                      label="Update channel"
                      value={draft.updates.channel}
                      onChange={(event) => update((next) => { next.updates.channel = event.target.value; })}
                    >
                      <option value="stable">Stable</option>
                      <option value="beta">Beta</option>
                    </SelectField>
                  </div>
                  <Switch
                    checked={draft.updates.auto_check}
                    onChange={(checked) => update((next) => { next.updates.auto_check = checked; })}
                    shortcut="core.update-auto"
                    label="Check for updates automatically"
                  />
                  <CheckForUpdatesButton />
                  <label className="settings-check">
                    <input type="checkbox" checked={false} disabled aria-describedby="remote-bind-note" readOnly />
                    <span>Allow remote control API binding</span>
                  </label>
                  <p id="remote-bind-note" className="ui-field__hint">
                    Always refused until TLS and authentication are implemented.
                  </p>
                </Panel>
              ),
            },
            {
              id: "core-behavior",
              label: "Core behavior",
              group: "System",
              icon: "settings",
              shortcut: "core.tab.behavior",
              content: (
                <Panel
                  id="core-behavior"
                  title="Background core behavior"
                  guidance="The core (ordonnanzd) is a separate background process. Save these options before quitting. If a separate service starts the core, that service controls whether it stays active. When Keep core running in background is on, quitting the app leaves the core running; Reconnect automatically remembers this profile when you open it again."
                >
                  <div className="settings-fields">
                    <Switch
                      checked={draft.window.keep_core_running_in_background}
                      onChange={(checked) => update((next) => { next.window.keep_core_running_in_background = checked; })}
                      shortcut="core.keep-background"
                      label="Keep core running in background"
                      hint="Quitting the app leaves the separate core running, so the tunnel stays up; reopening reattaches to it."
                    />
                    <Switch
                      checked={draft.window.auto_reconnect}
                      onChange={(checked) => update((next) => { next.window.auto_reconnect = checked; })}
                      shortcut="core.auto-reconnect"
                      label="Reconnect automatically"
                      hint="After you quit while connected, reopening reconnects the same profile if the core was not kept in the background."
                    />
                  </div>
                </Panel>
              ),
            },
          ]}
        />
      </div>

      <Dialog
        open={confirmUninstall}
        title="Uninstall the per-user core?"
        onClose={() => { if (!coreBusy) setConfirmUninstall(false); }}
        footer={<DialogActions dismiss={
          <Button disabled={coreBusy !== null} onClick={() => setConfirmUninstall(false)}>Cancel</Button>
        } actions={
          <Button variant="danger" loading={coreBusy === "uninstall"} onClick={() => void runUninstall()}>
            Uninstall core
          </Button>
        } />}
      >
        <p>Removes your standalone core commands, manual pages, guide and the Ordonnanz PATH entry. Your profiles, app settings and system helper are kept.</p>
        <p className="ui-field__hint">Close standalone core commands before uninstalling. Open a new terminal afterward to pick up PATH changes.</p>
        {coreError && <ErrorBanner message={coreError} />}
      </Dialog>

      <Dialog
        open={confirmReset}
        title="Reset all settings?"
        onClose={() => setConfirmReset(false)}
        footer={<DialogActions dismiss={
          <Button shortcut="core.confirm-cancel" onClick={() => setConfirmReset(false)}>Cancel</Button>
        } actions={
          <Button shortcut="core.confirm-reset" variant="danger" onClick={reset}>Reset settings</Button>
        } />}
      >
        <p>This restores every daemon-backed setting to defaults and may stop the local mixed proxy. Appearance, language and widget preferences are also reset.</p>
      </Dialog>
    </div>
  );
};
