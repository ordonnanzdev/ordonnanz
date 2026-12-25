import { useEffect, useState } from "react";
import type { ProfileView } from "../bridge/types";
import {
  profilesApi,
  settingsApi,
  type CapabilityView,
  type SettingsResponse,
} from "../daemonApi";
import {
  connectionModeCapabilityIssue,
  connectionModeLabel,
  connectionModeOption,
  connectionModeOptionsForPlatform,
} from "../connectionModes";
import { currentPlatform, type DesktopPlatform } from "../platform";
import type { ScreenId } from "../navigation";
import { useDesktopLayout } from "../desktopLayout";
import { useUiMode } from "../uiMode";
import { Icon } from "../components/Icon";
import { Badge, ContextHelp, Button, Dialog, DialogActions, ErrorBanner, StatusBadge } from "../components/ui";
import { describeFailure } from "./SettingsScreen";

export const ONBOARDING_STEPS = [
  { id: "welcome", label: "Welcome" },
  { id: "readiness", label: "Check this computer" },
  { id: "mode", label: "Connection mode" },
  { id: "finish", label: "Ready to connect" },
] as const;

export type OnboardingStepId = (typeof ONBOARDING_STEPS)[number]["id"];

export type OnboardingOutcome = "completed" | "skipped";

export interface OnboardingWizardProps {
  open: boolean;
  onClose: (outcome: OnboardingOutcome) => void;
  onNavigate?: (screen: ScreenId) => void;
  onOpenProfileImport?: () => void;
  initialSettings?: SettingsResponse;
  initialProfiles?: ProfileView[];
  initialStep?: number;
  platform?: DesktopPlatform;
}

const clampStep = (value: number | undefined): number => {
  if (!Number.isInteger(value)) return 0;
  return Math.min(Math.max(value ?? 0, 0), ONBOARDING_STEPS.length - 1);
};

const READINESS_KEYS: Record<DesktopPlatform, readonly string[]> = {
  macos: ["connection.tun", "connection.native_vpn", "connection.system_proxy"],
  windows: ["connection.windows_helper", "connection.tun", "connection.system_proxy"],
  linux: [
    "connection.linux_helper",
    "connection.linux_tools",
    "connection.linux_init",
    "connection.linux_dns",
    "connection.tun",
    "connection.system_proxy",
  ],
  other: ["connection.tun", "connection.system_proxy"],
};

const CAPABILITY_TITLES: Record<string, string> = {
  "connection.windows_helper": "Windows helper service",
  "connection.tun": "TUN / full-device VPN",
  "connection.native_vpn": "Native macOS VPN profile",
  "connection.system_proxy": "System proxy",
  "connection.linux_helper": "Linux helper and authorization",
  "connection.linux_tools": "Network tools",
  "connection.linux_init": "Service manager and init system",
  "connection.linux_dns": "Tunneled DNS",
};

const capabilityExplanation = (
  key: string,
  platform: DesktopPlatform,
  supported: boolean,
): string => {
  if (key === "connection.windows_helper") {
    return supported
      ? "The Windows helper service is installed and running. It creates the Wintun adapter and restores routes, DNS and firewall rules when you disconnect; later connections reuse the service without another administrator prompt."
      : "TUN modes need the Windows helper service. Open System → Permissions and choose Install Windows helper; Windows shows its own administrator approval prompt (UAC) with no terminal needed. Proxy-only modes do not need this service.";
  }
  if (key === "connection.linux_helper") {
    return supported
      ? "The Linux helper creates the TUN device, routes, firewall rules and DNS capture. Your first connection may ask for polkit approval once, then remembers it for your user."
      : "Install the distribution package and start the Linux helper service, or use a supported proxy mode, then return to Permissions and refresh.";
  }
  if (key === "connection.linux_tools") {
    return supported
      ? "The required ip and nft tools are installed, so the Linux helper can apply routes and firewall rules."
      : "Install iproute2 and nftables, then refresh readiness in Permissions.";
  }
  if (key === "connection.linux_init") {
    return supported
      ? "This system uses a supported service manager for the daemon and helper."
      : "No supported service manager was detected; start the daemon and helper manually or use a supported proxy mode.";
  }
  if (key === "connection.linux_dns") {
    return supported
      ? "Tunneled DNS captures resolver traffic through the helper without asking for a separate administrator password."
      : "DNS capture is unavailable until the Linux helper is running.";
  }
  if (key === "connection.tun") {
    if (supported) {
      return platform === "windows"
        ? "TUN sends traffic from the whole computer through the VPN using the helper-owned Wintun adapter. TUN only already provides full-device VPN capture without changing the system proxy; a separate Native Windows VPN profile in Windows Settings requires a signed VPN plug-in package and is not offered until that package is available."
        : platform === "macos"
          ? "TUN sends traffic from the whole computer through the VPN with the privileged utun helper. Routes and DNS are restored when you disconnect."
          : platform === "linux"
            ? "TUN sends traffic from the whole computer through the VPN using the Linux helper. Routes, firewall rules and DNS are restored when you disconnect."
            : "TUN sends traffic from the whole computer through the VPN and restores system networking when you disconnect.";
    }
    return "Full-device TUN is unavailable in this session. It stays disabled instead of faking support; review Permissions for the missing helper or system requirement, or use a supported proxy mode.";
  }
  if (key === "connection.native_vpn") {
    return supported
      ? "The native macOS VPN profile uses a signed Network Extension. Finish its approval and profile setup on the Permissions page before selecting this mode."
      : "The native macOS VPN profile is only available on macOS and needs the signed Network Extension setup. On this computer, use the standard TUN or proxy modes when they are supported.";
  }
  if (key === "connection.system_proxy") {
    if (supported) {
      return platform === "linux"
        ? "System-proxy mode uses the local mixed proxy and applies your GNOME or KDE proxy settings, restoring them on disconnect."
        : "System-proxy mode uses the local mixed proxy and applies your operating system proxy settings, restoring them on disconnect.";
    }
    return "System-proxy integration is unavailable in this session, so that mode stays disabled. Use a supported TUN or local-proxy mode instead, or review Permissions for details.";
  }
  return supported
    ? "This capability is supported on this computer."
    : "This capability is unavailable in this session; unsupported modes stay disabled instead of faking success.";
};

const statusForCapability = (capability: CapabilityView | undefined): string =>
  capability?.supported ? "supported" : "unavailable";

const modeIssue = (id: string, capabilities: CapabilityView[]) => {
  const issue = connectionModeCapabilityIssue(id, capabilities);
  if (issue) return issue;
  const option = connectionModeOption(id);
  const supported = (key: string) => capabilities.some((c) => c.key === key && c.supported);
  if (option.usesTun && id !== "native" && !supported("connection.tun")) {
    return "The service has not confirmed full-device tunnel support.";
  }
  if (option.usesOsProxy && !supported("connection.system_proxy")) {
    return "The service has not confirmed system proxy support.";
  }
  return null;
};

const recommendedMode = (settings: SettingsResponse, platform: DesktopPlatform) => {
  const available = connectionModeOptionsForPlatform(platform).filter(
    (option) => !modeIssue(option.id, settings.capabilities),
  );
  const saved = settings.settings.connection.mode;
  return available.find((option) => option.id === saved)?.id ??
    available.find((option) => option.id !== "native")?.id ?? "";
};

export const applySetupMode = async (
  previous: SettingsResponse, mode: string, platform: DesktopPlatform,
) => {
  const latest = await settingsApi.get();
  if (latest.settings.connection.mode !== previous.settings.connection.mode ||
      !connectionModeOptionsForPlatform(platform).some((item) => item.id === mode) ||
      modeIssue(mode, latest.capabilities)) {
    throw new Error("Connection options changed. Refresh setup before saving.");
  }
  if (latest.settings.connection.mode === mode) return latest;
  return settingsApi.update({
    ...latest.settings,
    connection: { ...latest.settings.connection, mode },
  });
};

export const OnboardingWizard = ({
  open,
  onClose,
  onNavigate,
  onOpenProfileImport,
  initialSettings,
  initialProfiles,
  initialStep,
  platform = currentPlatform(),
}: OnboardingWizardProps) => {
  const { layout, setLayout } = useDesktopLayout();
  const { mode: uiMode, setMode: setUiMode } = useUiMode();
  const [stepIndex, setStepIndex] = useState(() => clampStep(initialStep));
  const [settings, setSettings] = useState<SettingsResponse | null>(
    initialSettings ?? null,
  );
  const [profiles, setProfiles] = useState<ProfileView[]>(initialProfiles ?? []);
  const [loading, setLoading] = useState(!initialSettings);
  const [error, setError] = useState<string | null>(null);
  const [modeError, setModeError] = useState<string | null>(null);
  const [savingMode, setSavingMode] = useState(false);
  const [selectedMode, setSelectedMode] = useState(() =>
    initialSettings ? recommendedMode(initialSettings, platform) : "",
  );
  const [quickSetup, setQuickSetup] = useState(false);
  const [reloadToken, setReloadToken] = useState(0);

  useEffect(() => {
    if (!open) return;
    setQuickSetup(false);
    setStepIndex(clampStep(initialStep));
    setModeError(null);
    if (initialSettings) {
      const nextProfiles = initialProfiles ?? [];
      setSettings(initialSettings);
      setProfiles(nextProfiles);
      setSelectedMode(recommendedMode(initialSettings, platform));
      setError(null);
      setLoading(false);
      return;
    }
    let alive = true;
    setLoading(true);
    setError(null);
    Promise.all([
      settingsApi.get(),
      profilesApi.list(),
    ])
      .then(([nextSettings, profileList]) => {
        if (!alive) return;
        setSettings(nextSettings);
        setProfiles(profileList);
        setSelectedMode(recommendedMode(nextSettings, platform));
      })
      .catch((failure) => {
        if (!alive) return;
        setSettings(null);
        setProfiles([]);
        setSelectedMode("");
        setError(describeFailure(failure));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [open, initialSettings, initialProfiles, initialStep, platform, reloadToken]);

  const saveMode = async (mode: string) => {
    if (!settings || !mode || savingMode || loading) return;
    setSavingMode(true);
    setModeError(null);
    try {
      const updated = await applySetupMode(settings, mode, platform);
      setSettings(updated);
      setSelectedMode(mode);
      setQuickSetup(stepIndex === 0);
      setStepIndex(3);
    } catch (failure) {
      setModeError(describeFailure(failure));
    } finally {
      setSavingMode(false);
    }
  };

  const skip = () => onClose("skipped");
  const finish = () => onClose("completed");
  const finishAndOpen = (screen: ScreenId) => {
    onClose("completed");
    onNavigate?.(screen);
  };
  const finishAndImport = () => {
    onClose("completed");
    onOpenProfileImport?.();
  };

  const currentStep = ONBOARDING_STEPS[stepIndex] ?? ONBOARDING_STEPS[0];
  const capabilities = settings?.capabilities ?? [];
  const modeOptions = connectionModeOptionsForPlatform(platform);
  const validProfiles = profiles.filter((profile) => profile.valid);
  const readinessKeys = READINESS_KEYS[platform];
  const suggested = settings ? recommendedMode(settings, platform) : "";
  const suggestedChangesMode = Boolean(settings && suggested && suggested !== settings.settings.connection.mode);
  const selectedOption = connectionModeLabel(selectedMode);
  const canEditMode = Boolean(settings) && !loading && !savingMode;
  const noProfiles = validProfiles.length === 0;
  const finalButtonLabel = noProfiles && onOpenProfileImport
    ? "Import a profile"
    : onNavigate
      ? "Start using Connection"
      : "Finish";

  return (
    <Dialog
      open={open}
      size="wide"
      title="Set up ordonnanz"
      className="onboarding-dialog"
      onClose={() => {
        if (!savingMode) skip();
      }}
      footer={<DialogActions dismiss={
        <Button variant="ghost" disabled={savingMode} onClick={skip}>Skip onboarding</Button>
      } actions={<>
        {stepIndex > 0 && (
          <Button
            disabled={savingMode}
            onClick={() => {
              setModeError(null);
              setStepIndex(quickSetup ? 0 : stepIndex - 1);
              setQuickSetup(false);
            }}
          >
            Back
          </Button>
        )}
        {stepIndex === 0 && suggested && !loading && (
          <Button variant="secondary" loading={savingMode} onClick={() => void saveMode(suggested)}>
            {suggestedChangesMode ? `Use ${connectionModeLabel(suggested)}` : `Keep ${connectionModeLabel(suggested)}`}
          </Button>
        )}
        {stepIndex < ONBOARDING_STEPS.length - 1 ? (
          <Button
            variant="primary"
            disabled={savingMode || (stepIndex === 2 && (!canEditMode || !selectedMode))}
            loading={stepIndex === 2 && savingMode}
            onClick={() => {
              setModeError(null);
              if (stepIndex === 2) void saveMode(selectedMode);
              else setStepIndex(stepIndex + 1);
            }}
          >
            {stepIndex === 0 ? "Continue" : stepIndex === 2 ? "Save mode and continue" : "Continue"}
          </Button>
        ) : (
          <Button variant="primary" onClick={() => {
            if (noProfiles && onOpenProfileImport) finishAndImport();
            else if (onNavigate) finishAndOpen("connection");
            else finish();
          }}>
            {finalButtonLabel}
          </Button>
        )}
      </>} />}
    >
      <p className="ui-field__hint" role="status">
        {quickSetup ? "Connection mode saved" : `Step ${stepIndex + 1} of ${ONBOARDING_STEPS.length}: ${currentStep.label}`}
      </p>
      {!quickSetup && <ol className="onboarding-progress" aria-label="Onboarding progress">
        {ONBOARDING_STEPS.map((step, index) => (
          <li
            key={step.id}
            className={`onboarding-progress__item ${
              index === stepIndex ? "onboarding-progress__item--current" : ""
            } ${index < stepIndex ? "onboarding-progress__item--done" : ""}`}
            aria-current={index === stepIndex ? "step" : undefined}
          >
            <span className="onboarding-progress__number" aria-hidden="true">
              {index < stepIndex ? <Icon name="check" size={13} /> : index + 1}
            </span>
            <span>{step.label}</span>
          </li>
        ))}
      </ol>}

      <div className="onboarding-step">
        {stepIndex === 0 && (
          <>
            <div className="setup-intro">
              <small>ORDONNANZ &nbsp; / &nbsp; {({ macos: "macOS", linux: "Linux", windows: "Windows", other: "Desktop" })[platform]}</small>
              <h3>Welcome to ordonnanz</h3>
              <p>Review this computer and optionally adjust display preferences. Setup leaves your connection mode, profiles, permissions, routing and security unchanged unless you choose to change them.</p>
            </div>
            <section className="onboarding-preferences" aria-labelledby="onboarding-preferences-title">
              <div className="onboarding-preferences__heading">
                <h4 id="onboarding-preferences-title">Display preferences</h4>
                <span className="onboarding-optional-tag">Optional</span>
              </div>
              <p className="ui-field__hint">
                Recommended for a new installation: <strong>Compact</strong> and <strong>Basic</strong>.
                These change only how the app looks and which technical controls are shown. You can
                change them later in Settings → Appearance.
              </p>
              <div className="onboarding-preference-grid">
                <fieldset className="onboarding-choice-group">
                  <legend>Interface mode</legend>
                  <label className={`onboarding-choice ${uiMode === "basic" ? "onboarding-choice--selected" : ""}`}>
                    <input type="radio" name="onboarding-ui-mode" value="basic"
                      checked={uiMode === "basic"} onChange={() => setUiMode("basic")} />
                    <span>
                      <strong>Basic <Badge tone="info">Recommended</Badge></strong>
                      <small>Everyday actions with fewer technical controls.</small>
                    </span>
                  </label>
                  <label className={`onboarding-choice ${uiMode === "advanced" ? "onboarding-choice--selected" : ""}`}>
                    <input type="radio" name="onboarding-ui-mode" value="advanced"
                      checked={uiMode === "advanced"} onChange={() => setUiMode("advanced")} />
                    <span>
                      <strong>Advanced</strong>
                      <small>Adds technical metrics, diagnostics, paths and export actions.</small>
                    </span>
                  </label>
                </fieldset>
                <fieldset className="onboarding-choice-group">
                  <legend>Desktop layout</legend>
                  <label className={`onboarding-choice ${layout === "compact" ? "onboarding-choice--selected" : ""}`}>
                    <input type="radio" name="onboarding-desktop-layout" value="compact"
                      checked={layout === "compact"} onChange={() => setLayout("compact")} />
                    <span>
                      <strong>Compact <Badge tone="info">Recommended</Badge></strong>
                      <small>Groups everyday pages at the top of the sidebar.</small>
                    </span>
                  </label>
                  <label className={`onboarding-choice ${layout === "detailed" ? "onboarding-choice--selected" : ""}`}>
                    <input type="radio" name="onboarding-desktop-layout" value="detailed"
                      checked={layout === "detailed"} onChange={() => setLayout("detailed")} />
                    <span>
                      <strong>Detailed</strong>
                      <small>Shows every group expanded with extra inline spacing and help.</small>
                    </span>
                  </label>
                </fieldset>
              </div>
              <p className="ui-field__hint">
                Theme follows your system appearance by default. Change theme, density or font size
                later in Settings → Appearance.
              </p>
            </section>
            {loading ? <p role="status">Checking this computer…</p> : error ? (
              <ErrorBanner message={error} />
            ) : suggested && (
              <div className="onboarding-tip">
                <small>{suggested === settings?.settings.connection.mode ? "Your current mode" : "Suggested for this computer"}</small>
                <strong>{connectionModeLabel(suggested)}</strong>
                <p>{connectionModeOption(suggested).description}</p>
                {!connectionModeOption(suggested).usesTun && (
                  <strong>Only apps using the proxy will be covered.</strong>
                )}
                <p className="ui-field__hint">
                  {validProfiles.length ? "Choose a saved profile next." : "Next, add or import a profile."}
                  {" "}Your saved mode stays unchanged unless you explicitly choose to change it below or on the connection mode step.
                </p>
              </div>
            )}
            <ContextHelp label="How to run setup again"><p className="ui-field__hint">Run setup again from Settings → Onboarding.</p></ContextHelp>
          </>
        )}

        {modeError && <ErrorBanner message={modeError} action={
          <Button size="sm" onClick={() => setReloadToken((value) => value + 1)}>Refresh setup</Button>
        } />}
        {stepIndex === 1 && (
          <>
            <h3>Check this computer</h3>
            <p className="ui-field__hint">
              These results come live from the local ordonnanz service. Unsupported features stay
              disabled instead of claiming they work.
            </p>
            {loading ? (
              <p role="status">Checking local service and connection modes…</p>
            ) : (
              <>
                {error && (
                  <ErrorBanner
                    message={error}
                    action={
                      <Button size="sm" onClick={() => setReloadToken((value) => value + 1)}>
                        Retry
                      </Button>
                    }
                  />
                )}
                <section className="onboarding-readiness">
                  <header className="onboarding-readiness__header">
                    <h4>Local service</h4>
                    <StatusBadge status={settings ? "supported" : "unavailable"} />
                  </header>
                  <p>
                    {settings
                      ? "The desktop app reached the local ordonnanz service and read its settings and capabilities."
                      : "The desktop app could not reach the local ordonnanz service. Start ordonnanzd or the installed ordonnanz helper service, then retry."}
                  </p>
                </section>
                <div className="onboarding-readiness-grid">
                  {readinessKeys.map((key) => {
                    const capability = capabilities.find((item) => item.key === key);
                    return (
                      <section className="onboarding-readiness" key={key}>
                        <header className="onboarding-readiness__header">
                          <h4>{CAPABILITY_TITLES[key] ?? key}</h4>
                          <StatusBadge status={statusForCapability(capability)} />
                        </header>
                        <p>
                          {capabilityExplanation(key, platform, Boolean(capability?.supported))}
                        </p>
                        <p className="ui-field__hint">
                          {capability?.detail ??
                            "The local service did not report this capability flag."}
                        </p>
                      </section>
                    );
                  })}
                </div>
                <p className="ui-field__hint">
                  Need to install a helper or approve a system permission? Open System → Permissions
                  for platform-specific instructions. You can finish onboarding first and return
                  there when you are ready to connect.
                </p>
              </>
            )}
          </>
        )}

        {stepIndex === 2 && (
          <>
            <h3>Choose a connection mode</h3>
            <p className="ui-field__hint">
              Choose how ordonnanz should carry traffic on this computer. You can change this later
              in System → Core. Disabled modes show exactly what is missing instead of being
              offered falsely.
            </p>
            {loading ? (
              <p role="status">Loading connection modes…</p>
            ) : !settings ? (
              <ErrorBanner
                message={
                  error ??
                  "The local ordonnanz service is unavailable, so connection modes cannot be checked right now."
                }
                action={
                  <Button size="sm" onClick={() => setReloadToken((value) => value + 1)}>
                    Retry
                  </Button>
                }
              />
            ) : (
              <fieldset className="onboarding-modes">
                <legend>Connection mode</legend>
                {modeOptions.map((option) => {
                  const issue = modeIssue(option.id, capabilities);
                  const disabled = Boolean(issue) || !canEditMode;
                  const checked = selectedMode === option.id;
                  return (
                    <label
                      key={option.id}
                      className={`onboarding-mode ${checked ? "onboarding-mode--selected" : ""} ${
                        disabled ? "onboarding-mode--disabled" : ""
                      }`}
                    >
                      <input
                        type="radio"
                        name="onboarding-connection-mode"
                        value={option.id}
                        checked={checked}
                        disabled={disabled}
                        onChange={() => {
                          setSelectedMode(option.id);
                          setModeError(null);
                        }}
                      />
                      <span className="onboarding-mode__body">
                        <strong>{option.label}</strong>
                        <span className="ui-field__hint">{option.description}</span>
                        {issue && (
                          <span className="ui-field__error" role="note">
                            {issue}
                          </span>
                        )}
                      </span>
                    </label>
                  );
                })}
              </fieldset>
            )}

            <ContextHelp label="How to choose a connection mode">
              <p className="ui-field__hint">
                Not sure? TUN only is a good choice when it is available: it captures the whole
                computer without changing your system proxy. If TUN is unavailable, choose the
                supported proxy mode and review Permissions later.
              </p>
            </ContextHelp>
          </>
        )}

        {stepIndex === 3 && (
          <>
            <h3>Ready to connect</h3>
            <p>Here is what is ready and what to do next.</p>
            <dl className="onboarding-summary">
              <div>
                <dt>Local service</dt>
                <dd>
                  {settings
                    ? "Checked and reachable."
                    : "Not checked — the local service was unavailable. Start or install it, then retry from Permissions."}
                </dd>
              </div>
              <div>
                <dt>Connection mode</dt>
                <dd>
                  {settings && selectedMode
                    ? `${selectedOption} is saved. Change it later in System → Core.`
                    : "Not changed because the local service was unavailable."}
                </dd>
              </div>
              <div>
                <dt>Display preferences</dt>
                <dd>
                  {layout === "compact" ? "Compact layout" : "Detailed layout"} · {uiMode === "basic" ? "Basic interface" : "Advanced interface"}.
                  {" "}Change them later in Settings → Appearance.
                </dd>
              </div>
              <div>
                <dt>Profiles</dt>
                <dd>
                  {selectedMode === "optimizer"
                    ? "Optimizer only needs no VPN profile or server. Add one only if you also want a VPN connection."
                    : validProfiles.length > 0
                      ? `${validProfiles.length} valid profile${
                          validProfiles.length === 1 ? " is" : "s are"
                        } ready. Pick one on Connection.`
                      : "No valid profile yet. Import a share link, config file, subscription or profile from another VPN app before connecting."}
                </dd>
              </div>
            </dl>
            {noProfiles && validProfiles.length === 0 && selectedMode !== "optimizer" && (
              <div className="onboarding-tip" role="note">
                <strong>Import a profile to connect</strong>
                <p>
                  No valid profile is available yet. Import one from Profiles, or finish setup now
                  and add one whenever you are ready.
                </p>
                {onOpenProfileImport && (
                  <div className="permissions-actions">
                    <Button variant="primary" onClick={finishAndImport}>Import a profile</Button>
                  </div>
                )}
              </div>
            )}
            <div className="onboarding-tip" role="note">
              <strong>What happens next</strong>
              <ol>
                <li>Add or import a validated profile on Profiles if you have not done so yet.</li>
                <li>Open Connection, choose the profile and press Connect.</li>
                <li>
                  When you disconnect, ordonnanz tears down the VPN adapter and restores routes,
                  DNS and system proxy settings it changed.
                </li>
              </ol>
            </div>
            {onNavigate && (
              <div className="permissions-actions">
                <Button onClick={() => finishAndOpen("profiles")}>Finish and open Profiles</Button>
                <Button onClick={() => finishAndOpen("connection")}>Finish and open Connection</Button>
                <Button variant="ghost" onClick={() => finishAndOpen("onboarding")}>
                  Finish and open Permissions
                </Button>
              </div>
            )}
            <p className="ui-field__hint">
              You can run this setup again at any time from Settings → Onboarding.
            </p>
          </>
        )}
      </div>
    </Dialog>
  );
};
