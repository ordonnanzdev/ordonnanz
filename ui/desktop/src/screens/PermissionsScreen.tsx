import { useEffect, useRef, useState } from "react";
import {
  profilesApi,
  settingsApi,
  statusApi,
  type CapabilityView,
  type ProxyStatusResponse,
} from "../daemonApi";
import {
  nativeExtensionActivate,
  nativeExtensionDeactivate,
  nativeExtensionStatus,
  nativeInstallTunHelper,
  nativeOpenLocalNetworkSettings,
  nativeOpenSigningTarget,
  nativeOpenSystemSettings,
  nativeRequestLocalNetworkPermission,
  nativePickProvisioningProfile,
  nativeProfileInstall,
  nativeProfileRemove,
  nativeSignAndRelaunch,
  nativeSigningIdentities,
  nativeSigningSetup,
  windowsHelperInstall,
  windowsHelperStart,
  windowsHelperStatus,
  type NativeExtensionStatus,
  type SigningHelperTarget,
  type SigningIdentity,
  type SigningSetup,
  type WindowsHelperStatus,
} from "../bridge/client";
import { useI18n } from "../i18n";
import { useDesktopLayout } from "../desktopLayout";
import {
  Button,
  ContextHelp,
  Dialog,
  DialogActions,
  ErrorBanner,
  Panel,
  SelectField,
  StatusBadge,
  Switch,
  TextField,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import type { ScreenId } from "../navigation";
import { describeFailure } from "./SettingsScreen";
import { currentPlatform } from "../platform";

export interface PermissionsScreenProps {
  initialCapabilities?: CapabilityView[];
  initialProxy?: ProxyStatusResponse | null;
  initialError?: string | null;
  onNavigate?: (screen: ScreenId) => void;
  onStartOnboarding?: () => void;
  initialWindowsHelperStatus?: WindowsHelperStatus | null;
}

const capabilityState = (capability: CapabilityView | undefined): string => {
  if (!capability) return "unknown";
  return capability.supported ? "supported" : "unimplemented";
};

const fetchReadiness = () =>
  Promise.all([
    settingsApi.capabilities(),
    statusApi.proxy().catch(() => null as ProxyStatusResponse | null),
  ]);

export const PermissionsScreen = ({
  initialCapabilities,
  initialProxy,
  initialError,
  onNavigate,
  onStartOnboarding,
  initialWindowsHelperStatus,
}: PermissionsScreenProps) => {
  const { t } = useI18n();
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const windowsHelperHelp = "Full-device TUN needs a small background Windows service. Install it once with the button below; Windows shows its own administrator approval prompt (UAC), and you never need to open a terminal. After installation, future connections reuse the service without asking again. If you cancel or deny approval, nothing is changed and you can retry or keep using system-proxy/local-proxy modes.";
  const nativeWindowsHelp = "TUN only already provides full-device VPN capture through this helper. A separate Native Windows VPN profile in Windows Settings requires a signed VPN plug-in package and is not offered until that package is available.";
  const linuxHints = ["helperHint", "systemdHint", "proxyHint", "profileHint", "autostartHint"] as const;
  const [capabilities, setCapabilities] = useState<CapabilityView[]>(initialCapabilities ?? []);
  const [proxy, setProxy] = useState<ProxyStatusResponse | null>(initialProxy ?? null);
  const [error, setError] = useState<string | null>(initialError ?? null);
  const [loading, setLoading] = useState(initialCapabilities === undefined && !initialError);
  const [nativeStatus, setNativeStatus] = useState<NativeExtensionStatus | null>(null);
  const [nativeBusy, setNativeBusy] = useState(false);
  const [nativeDone, setNativeDone] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [signOpen, setSignOpen] = useState(false);
  const [signIdentities, setSignIdentities] = useState<SigningIdentity[]>([]);
  const [signIdentity, setSignIdentity] = useState("");
  const [signAppProfile, setSignAppProfile] = useState("");
  const [signExtensionProfile, setSignExtensionProfile] = useState("");
  const [signBusy, setSignBusy] = useState(false);
  const [signError, setSignError] = useState<string | null>(null);
  const [signNotice, setSignNotice] = useState<string | null>(null);
  const [signingSetup, setSigningSetup] = useState<SigningSetup | null>(null);
  const [windowsHelper, setWindowsHelper] = useState<WindowsHelperStatus | null>(
    initialWindowsHelperStatus ?? null,
  );
  const [windowsHelperBusy, setWindowsHelperBusy] = useState(false);
  const approvalOpened = useRef(false);
  const [profiles, setProfiles] = useState<string[]>([]);
  const [selected, setSelected] = useState("");
  const [wifiOnDemand, setWifiOnDemand] = useState(false);
  const [removeTarget, setRemoveTarget] = useState<"all" | "one" | null>(null);
  const platform = currentPlatform();
  const isMac = platform === "macos";
  const isWindows = platform === "windows";

  useEffect(() => {
    if (initialCapabilities !== undefined || initialError !== undefined) return;
    let alive = true;
    fetchReadiness()
      .then(([response, proxyStatus]) => {
        if (!alive) return;
        setCapabilities(response.capabilities);
        setProxy(proxyStatus);
      })
      .catch((failure) => {
        if (alive) setError(describeFailure(failure));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [initialCapabilities, initialError]);

  useEffect(() => {
    if (!isMac) return;
    let alive = true;
    const refresh = () => {
      nativeExtensionStatus()
        .then((status) => {
          if (!alive) return;
          setNativeStatus(status);
          if (status.state !== "activated") setNativeDone(false);
        })
        .catch(() => {
          if (alive) {
            setNativeStatus(null);
            setNativeDone(false);
          }
        });
    };
    refresh();
    const timer = window.setInterval(refresh, 2500);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [isMac]);

  useEffect(() => {
    if (!isMac || nativeStatus?.state !== "needs_approval" || approvalOpened.current) return;
    approvalOpened.current = true;
    void nativeOpenSystemSettings().catch(() => undefined);
  }, [isMac, nativeStatus?.state]);

  useEffect(() => {
    if (!isWindows || initialWindowsHelperStatus !== undefined) return;
    let alive = true;
    windowsHelperStatus()
      .then((status) => {
        if (alive) setWindowsHelper(status);
      })
      .catch((failure) => {
        if (alive) {
          setWindowsHelper({
            state: "unsupported",
            message: describeFailure(failure),
          });
        }
      });
    return () => {
      alive = false;
    };
  }, [isWindows, initialWindowsHelperStatus]);

  const refreshWindowsHelper = async () => {
    try {
      setWindowsHelper(await windowsHelperStatus());
    } catch (failure) {
      setWindowsHelper({
        state: "unsupported",
        message: describeFailure(failure),
      });
    }
  };

  const runWindowsHelper = async (action: "install" | "start") => {
    if (!isWindows || windowsHelperBusy) return;
    setWindowsHelperBusy(true);
    setError(null);
    setNotice(null);
    try {
      const message =
        action === "install"
          ? await windowsHelperInstall()
          : await windowsHelperStart();
      setNotice(message);
      await refreshWindowsHelper();
      fetchReadiness()
        .then(([response, proxyStatus]) => {
          setCapabilities(response.capabilities);
          setProxy(proxyStatus);
        })
        .catch(() => undefined);
    } catch (failure) {
      setError(describeFailure(failure));
      await refreshWindowsHelper();
    } finally {
      setWindowsHelperBusy(false);
    }
  };

  useEffect(() => {
    if (!isMac || loading) return;
    let alive = true;
    profilesApi.list().then((items) => {
      if (!alive) return;
      const names = items.filter((item) => item.valid).map((item) => item.name);
      setProfiles(names);
      setSelected((previous) => names.includes(previous) ? previous : names.length === 1 ? names[0] : "");
    }).catch((failure) => {
      if (alive) setError(describeFailure(failure));
    });
    return () => { alive = false; };
  }, [isMac, loading]);

  const runNativeSetup = async () => {
    if (!isMac || nativeBusy) return;
    if (!selected || !profiles.includes(selected)) return;
    approvalOpened.current = false;
    setNativeDone(false);
    setNotice(null);
    setNativeBusy(true);
    setError(null);
    try {
      const current = await statusApi.status();
      if (current.state !== "idle") throw new Error("Disconnect before changing native VPN profiles.");
      let status = await nativeExtensionStatus();
      if (status.state !== "activated") status = await nativeExtensionActivate();
      setNativeStatus(status);
      for (let attempt = 0; attempt < 80; attempt += 1) {
        if (status.state === "activated" || status.state === "failed" || status.state === "idle") break;
        await new Promise((resolve) => setTimeout(resolve, 1500));
        status = await nativeExtensionStatus();
        setNativeStatus(status);
      }
      if (status.state !== "activated") {
        throw new Error(
          status.message || "Approve the ordonnanz Network Extension in System Settings, then retry.",
        );
      }
      const settingsResponse = await settingsApi.get();
      const nextSettings = structuredClone(settingsResponse.settings);
      nextSettings.connection.mode = "native";
      if ((await statusApi.status()).state !== "idle") throw new Error("Disconnect before installing this profile.");
      await nativeProfileInstall(selected, wifiOnDemand);
      await settingsApi.update(nextSettings);
      setNativeDone(true);
      setNativeStatus(await nativeExtensionStatus());
      setNotice("Native macOS VPN profile is ready. Open Connection and press Connect.");
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setNativeBusy(false);
    }
  };

  const removeNativeSetup = async () => {
    if (!isMac || nativeBusy || !removeTarget || (removeTarget === "one" && !selected)) return;
    setRemoveTarget(null);
    setNativeBusy(true);
    setError(null);
    setNotice(null);
    try {
      if ((await statusApi.status()).state !== "idle") throw new Error("Disconnect before removing native VPN profiles.");
      if (removeTarget === "one") {
        await nativeProfileRemove(selected);
        setNativeDone(false);
        setNotice("The selected VPN entry was removed. Its local profile is still available.");
        return;
      }
      const settingsResponse = await settingsApi.get();
      if (settingsResponse.settings.connection.mode === "native") {
        const nextSettings = structuredClone(settingsResponse.settings);
        nextSettings.connection.mode = "system-proxy";
        await settingsApi.update(nextSettings);
      }
      await nativeProfileRemove(null);
      const status = await nativeExtensionDeactivate();
      setNativeStatus(status);
      setNativeDone(false);
      if (status.state === "failed") throw new Error(status.message);
      setNotice(status.state === "idle" ? "Native macOS VPN setup removed." : status.message);
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setNativeBusy(false);
    }
  };

  const applySigningSetup = (setup: SigningSetup) => {
    setSigningSetup(setup);
    setSignIdentities(setup.identities);
    setSignIdentity((previous) =>
      setup.identities.some((identity) => identity.id === previous)
        ? previous
        : (setup.identities[0]?.id ?? ""),
    );
    setSignAppProfile((previous) => previous || setup.app_profiles[0] || "");
    setSignExtensionProfile(
      (previous) => previous || setup.extension_profiles[0] || "",
    );
  };

  const openSignDialog = async () => {
    setSignOpen(true);
    setSignError(null);
    setSignNotice(null);
    setSignBusy(false);
    try {
      const setup = await nativeSigningSetup();
      applySigningSetup(setup);
    } catch (failure) {
      try {
        const identities = await nativeSigningIdentities();
        setSignIdentities(identities);
        setSignIdentity((previous) =>
          identities.some((identity) => identity.id === previous)
            ? previous
            : (identities[0]?.id ?? ""),
        );
      } catch {
        setSignIdentities([]);
      }
      setSignError(describeFailure(failure));
    }
  };

  const refreshSigningSetup = async () => {
    setSignError(null);
    try {
      const setup = await nativeSigningSetup();
      applySigningSetup(setup);
      if (setup.app_profiles.length > 0) setSignAppProfile(setup.app_profiles[0]);
      if (setup.extension_profiles.length > 0) {
        setSignExtensionProfile(setup.extension_profiles[0]);
      }
    } catch (failure) {
      setSignError(describeFailure(failure));
    }
  };

  const openSigningTarget = async (target: SigningHelperTarget) => {
    setSignError(null);
    try {
      await nativeOpenSigningTarget(target);
    } catch (failure) {
      setSignError(describeFailure(failure));
    }
  };

  const chooseSigningProfile = async (kind: "app" | "extension") => {
    setSignError(null);
    try {
      const selected = await nativePickProvisioningProfile(
        kind === "app"
          ? "Choose the host app provisioning profile (org.ordonnanz.desktop)"
          : "Choose the Network Extension provisioning profile (org.ordonnanz.desktop.packet-tunnel)",
      );
      if (selected) {
        if (kind === "app") setSignAppProfile(selected);
        else setSignExtensionProfile(selected);
      }
    } catch (failure) {
      setSignError(describeFailure(failure));
    }
  };

  const submitSigningWith = async (
    identity: string,
    appProfile: string,
    extensionProfile: string,
  ) => {
    if (signBusy) return;
    setSignBusy(true);
    setSignError(null);
    setSignNotice(null);
    try {
      const result = await nativeSignAndRelaunch({
        identity,
        app_profile: appProfile.trim(),
        extension_profile: extensionProfile.trim(),
      });
      setSignNotice(result.message);
    } catch (failure) {
      setSignError(describeFailure(failure));
    } finally {
      setSignBusy(false);
    }
  };

  const submitSigning = () =>
    submitSigningWith(signIdentity, signAppProfile, signExtensionProfile);

  const retry = () => {
    setLoading(true);
    setError(null);
    fetchReadiness()
      .then(([response, proxyStatus]) => {
        setCapabilities(response.capabilities);
        setProxy(proxyStatus);
      })
      .catch((failure) => setError(describeFailure(failure)))
      .finally(() => setLoading(false));
  };

  if (loading) {
    return (
      <Panel title="Permissions and onboarding" shortcut="onboarding.main" guidance="Backend readiness before connecting.">
        <p role="status">Checking daemon readiness…</p>
      </Panel>
    );
  }

  if (error && capabilities.length === 0) {
    return (
      <div className="permissions-screen">
        <Panel title="Permissions and onboarding" shortcut="onboarding.main" guidance="Backend readiness before connecting.">
          <ErrorBanner
            message={error}
            action={<Button size="sm" shortcut="onboarding.retry" onClick={retry}>Retry</Button>}
          />
          <p className="ui-field__hint">
            The desktop client talks only to the local ordonnanzd control socket. Start the daemon for your user, then retry; unavailable capabilities are never faked.
          </p>
        </Panel>
      </div>
    );
  }

  const tun = capabilities.find((capability) => capability.key === "connection.tun");
  const systemProxy = capabilities.find((capability) => capability.key === "connection.system_proxy");
  const linuxCapabilities = capabilities.filter(
    (capability) =>
      capability.key.startsWith("connection.linux_") &&
      capability.key !== "connection.linux_profile",
  );
  const linuxProfile = capabilities.find(
    (capability) => capability.key === "connection.linux_profile",
  );
  const isLinux = platform === "linux" && linuxCapabilities.length > 0;
  const linuxCapabilityLabel = (key: string) =>
    t(`permissions.linux.cap.${key.replace("connection.linux_", "")}`);
  const otherCapabilities = capabilities.filter(
    (capability) =>
      capability.key !== "connection.tun" &&
      capability.key !== "connection.native_vpn" &&
      capability.key !== "connection.system_proxy" &&
      !capability.key.startsWith("connection.linux_"),
  );
  const nativeCoreReady = capabilities.some(
    (item) => item.key === "connection.native_vpn" && item.supported,
  );
  const linuxPanelCapabilities = [
    ...linuxCapabilities,
    ...(linuxProfile ? [linuxProfile] : []),
  ];
  const proxySummary = proxy
    ? proxy.running
      ? `Local mixed proxy is running in ${proxy.mode} mode${proxy.bind ? ` on ${proxy.bind}${proxy.port ? `:${proxy.port}` : ""}` : ""} (${proxy.protocols.join(", ")}).`
      : `Local proxy is not running${proxy.detail ? ` — ${proxy.detail}` : "."}`
    : "Proxy status is not available yet.";
  const windowsHelperBadge =
    windowsHelper?.state === "running"
      ? "supported"
      : windowsHelper?.state === "stopped"
        ? "blocked"
        : windowsHelper?.state === "missing"
          ? "unavailable"
          : windowsHelper?.state === "unsupported"
            ? "unsupported"
            : "unknown";

  return (
    <div className="permissions-screen">
      {notice && (
        <p className="ui-field__hint" role="status">{notice}</p>
      )}
      {error && (
        <ErrorBanner
          message={error}
          action={<Button size="sm" shortcut="onboarding.retry" onClick={retry}>Retry</Button>}
        />
      )}
      <Panel
        title="Permissions and onboarding"
        shortcut="onboarding.main"
        guidance={compact
          ? "What this computer can use to carry traffic is reported by the core. Choose a mode in Core, then connect a validated profile from Connection."
          : "What this computer can use to carry traffic, reported live by the daemon. Daemon capability flags decide which connection modes are usable; unsupported combinations stay disabled in Core instead of faking success."}
        actions={
          onStartOnboarding ? (
            <Button
              size="sm"
              variant="primary"
              shortcut="onboarding.start"
              onClick={onStartOnboarding}
            >
              Start guided onboarding
            </Button>
          ) : undefined
        }
      >
        <div className="permissions-grid">
          <section className="permission-card">
            <header className="permission-card__header">
              <div className="ui-help-row">
                <h3>TUN / full-device VPN</h3>
                <ContextHelp label="TUN / full-device VPN">
                  <p>{isMac ? "Install the helper once with administrator approval. Allow Local Network access to reach local devices."
                    : isLinux ? "The Linux helper must be running. The first connection may ask for polkit authorization."
                      : "The system helper must be running and authorized."}</p>
                </ContextHelp>
              </div>
              <StatusBadge status={capabilityState(tun)} />
            </header>
            <p>{tun?.detail ?? "The daemon did not report a TUN capability flag."}</p>
            {!compact && <p className="ui-field__hint">
              {
                tun?.supported
                  ? isMac
                    ? "macOS TUN uses a privileged utun helper installed once with administrator authorization; it runs in the background across launches and restores routes/DNS on disconnect."
                    : isLinux
                      ? "TUN mode can be selected in Core; the Linux helper must be active and the first connection may ask for polkit authorization once, then remembers it for your user."
                      : "TUN mode can be selected in Core when the required system helper is available and authorized."
                  : isMac
                    ? "The TUN helper is unavailable in this daemon session; start ordonnanz from the desktop app or use system-proxy mode."
                    : isLinux
                      ? "Full-device TUN is unavailable in this session; install/start the Linux helper and its ip/nft tools, or use system-proxy/local-proxy mode when it is available."
                      : "Full-device TUN is unavailable in this session; install or start the required system helper or use a supported proxy mode."
              }
            </p>}
            {isMac && tun?.supported && (
              <>
                {!compact && <p className="ui-field__hint">
                  macOS Local Network permission lets TUN mode reach local routers and devices. Allow ordonnanz when prompted; if access was denied, open Local Network settings and enable it.
                </p>}
                <div className="permissions-actions">
                  <Button
                    size="sm"
                    shortcut="onboarding.install-tun"
                    onClick={() =>
                      void nativeInstallTunHelper()
                        .then((message) => setNotice(message))
                        .catch((failure) => setError(describeFailure(failure)))
                    }
                  >
                    Install TUN helper once
                  </Button>
                  <Button
                    size="sm"
                    shortcut="onboarding.local-network"
                    onClick={() =>
                      void nativeRequestLocalNetworkPermission().catch((failure) =>
                        setError(describeFailure(failure)),
                      )
                    }
                  >
                    Request Local Network access
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    shortcut="onboarding.local-network-settings"
                    onClick={() =>
                      void nativeOpenLocalNetworkSettings().catch((failure) =>
                        setError(describeFailure(failure)),
                      )
                    }
                  >
                    Open Local Network settings
                  </Button>
                </div>
              </>
            )}
          </section>
          <section className="permission-card">
            <header className="permission-card__header">
              <div className="ui-help-row">
                <h3>System proxy mode</h3>
                <ContextHelp label="System proxy mode">
                  <p>Uses the local HTTP/SOCKS proxy and restores OS proxy settings on disconnect.
                    {isLinux && " System proxy requires runtime GNOME or KDE integration."}</p>
                </ContextHelp>
              </div>
              <StatusBadge status={capabilityState(systemProxy)} />
            </header>
            <p>{systemProxy?.detail ?? "The daemon did not report a system-proxy capability flag."}</p>
            <p className="ui-field__hint">{proxySummary}</p>
            {compact ? !systemProxy?.supported && <p className="ui-field__hint">Use Local proxy or configure the proxy manually.</p> : <p className="ui-field__hint">
              {
                systemProxy?.supported
                  ? "Uses the local mixed HTTP/SOCKS proxy and OS proxy settings, restored on disconnect."
                  : isLinux
                    ? "OS system-proxy integration is unavailable in this session; on Linux use Local proxy only, a runtime-detected GNOME/KDE session, or manual proxy variables."
                    : "OS system-proxy integration is unavailable in this session; use Local proxy only or configure proxy settings manually."
              }
            </p>}
          </section>
        </div>
        {!compact && <p className="ui-field__hint">
          Pick the mode in Core, save, then connect a validated profile from Connection.
        </p>}
        {onNavigate && (
          <div className="permissions-actions">
            <Button shortcut="onboarding.open-connection" onClick={() => onNavigate("connection")}>Open Connection</Button>
            <Button shortcut="onboarding.open-profiles" onClick={() => onNavigate("profiles")}>Open Profiles</Button>
            <Button shortcut="onboarding.open-core" onClick={() => onNavigate("core")}>Open Core</Button>
            <Button shortcut="onboarding.open-settings" variant="ghost" onClick={() => onNavigate("settings")}>Open Settings</Button>
          </div>
        )}
      </Panel>
      {isWindows && (
        <Panel
          title="Windows helper service"
          shortcut="onboarding.windows"
          guidance={compact ? `No terminal or command window is needed. ${windowsHelperHelp} ${nativeWindowsHelp}`
            : "Native Windows setup for full-device TUN. No terminal or command window is needed."}
        >
          <section className="permission-card">
            <header className="permission-card__header">
              <h3>Helper service</h3>
              <StatusBadge status={windowsHelperBadge} />
            </header>
            <p>
              {windowsHelper?.message ?? "Checking the Windows helper service status…"}
            </p>
            {compact ? windowsHelper?.state === "missing" && <p className="ui-field__hint">Windows asks for administrator approval.</p> : <>
            <p className="ui-field__hint">{windowsHelperHelp}</p>
            <p className="ui-field__hint">{nativeWindowsHelp}</p></>}
            <div className="permissions-actions">
              {windowsHelper?.state === "missing" && (
                <Button
                  size="sm"
                  variant="primary"
                  shortcut="onboarding.windows-install"
                  loading={windowsHelperBusy}
                  onClick={() => {
                    void runWindowsHelper("install");
                  }}
                >
                  Install Windows helper
                </Button>
              )}
              {windowsHelper?.state === "stopped" && (
                <>
                  <Button
                    size="sm"
                    variant="primary"
                    shortcut="onboarding.windows-start"
                    loading={windowsHelperBusy}
                    onClick={() => {
                      void runWindowsHelper("start");
                    }}
                  >
                    Start Windows helper
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    shortcut="onboarding.windows-reinstall"
                    loading={windowsHelperBusy}
                    onClick={() => {
                      void runWindowsHelper("install");
                    }}
                  >
                    Reinstall Windows helper
                  </Button>
                </>
              )}
              <Button
                size="sm"
                variant={windowsHelper?.state === "running" ? "ghost" : "secondary"}
                shortcut="onboarding.windows-refresh"
                loading={windowsHelperBusy && windowsHelper?.state === "running"}
                disabled={windowsHelperBusy}
                onClick={() => {
                  void refreshWindowsHelper();
                }}
              >
                Check again
              </Button>
            </div>
            {windowsHelper?.state === "running" && (
              <p className="ui-field__hint" role="status">
                The helper service is running. Pick TUN only or another supported mode in Core, save, then connect a profile from Connection.
              </p>
            )}
          </section>
        </Panel>
      )}
      {isLinux && (
        <Panel
          title={t("permissions.linux.title")}
          shortcut="onboarding.linux"
          guidance={linuxHints.map((key) => t(`permissions.linux.${key}`)).join(" ")}
          actions={<Button size="sm" shortcut="onboarding.linux-refresh" onClick={retry}>Refresh readiness</Button>}
        >
          <div className="permissions-grid">
            {linuxPanelCapabilities.map((capability) => (
              <section className="permission-card" key={capability.key}>
                <header className="permission-card__header">
                  <h3>{linuxCapabilityLabel(capability.key)}</h3>
                  <StatusBadge status={capabilityState(capability)} />
                </header>
                <p>{capability.detail}</p>
              </section>
            ))}
          </div>
          {!compact && <div className="ui-field__hint">
            {linuxHints.map((key) => (
              <p key={key}>{t(`permissions.linux.${key}`)}</p>
            ))}
            <Button size="sm" shortcut="onboarding.linux-refresh" onClick={retry}>
              Refresh readiness
            </Button>
          </div>}
        </Panel>
      )}
      {isMac && (
        <Panel
          title="Native macOS VPN profile (TUN)"
          shortcut="onboarding.native"
          guidance="Choose a validated local profile. macOS may ask you to approve the extension and VPN configuration."
        >
          <div className="permissions-native-grid">
          <section className="permission-card">
            <header className="permission-card__header">
              <div className="ui-help-row">
                <h3>Network Extension setup</h3>
                <ContextHelp label="Network Extension setup">
                  <p>macOS lists extensions from signed apps. To approve the extension, open
                    System Settings → General → Login Items &amp; Extensions → Network Extensions.
                    On macOS 12–14, use Privacy &amp; Security.</p>
                </ContextHelp>
              </div>
              <StatusBadge
                status={
                  nativeDone || nativeStatus?.state === "activated"
                    ? "supported"
                    : nativeStatus?.state === "failed"
                      ? "unavailable"
                      : "pending"
                }
              />
            </header>
            {nativeStatus?.state === "failed" ? (
              <ErrorBanner message={nativeStatus.message} />
            ) : (
              <p className="ui-field__hint">
                {
                  nativeStatus?.message ||
                  "Activate the signed system extension, approve it in System Settings, and install the native profile automatically."
                }
              </p>
            )}
            {compact ? nativeStatus?.state === "needs_approval" && (
              <p className="ui-field__hint">Approve the extension in System Settings to continue.</p>
            ) : <p className="ui-field__hint">
              If macOS asks for approval (signed builds only), open System Settings &gt; General &gt; Login Items &amp; Extensions &gt; Extensions &gt; Network Extensions, allow ordonnanz, then return here. On macOS 12-14 this appears under Privacy &amp; Security &gt; Security.
            </p>}
            <SelectField
              label="Native VPN profile"
              value={selected}
              disabled={nativeBusy || profiles.length === 0}
              onChange={(event) => {
                setSelected(event.target.value);
                setWifiOnDemand(false);
                setNativeDone(false);
                setNotice(null);
              }}
              essentialHint={!compact || profiles.length === 0}
              hint={profiles.length ? "Installing adds or updates this entry in System Settings and selects native mode. Connect separately." : "Add a valid profile in Profiles first."}
            >
              <option value="">Select a profile…</option>
              {profiles.map((name) => <option key={name} value={name}>{name}</option>)}
            </SelectField>
            <Switch
              label="Connect on demand over Wi-Fi"
              checked={wifiOnDemand}
              disabled={!selected || nativeBusy || !nativeCoreReady}
              onChange={setWifiOnDemand}
              essentialHint hint={compact ? "Keep the app and core running. Installing with this off clears the Wi-Fi rule."
                : "Keep the desktop app and core running. Installing with this off clears the Wi-Fi rule for this profile."}
            />
            {!nativeCoreReady && (
              <p className="ui-field__hint">Start the desktop core and refresh readiness to enable native VPN setup.</p>
            )}
            <Button variant="primary" disabled={!selected || !nativeCoreReady} shortcut="onboarding.native-setup" loading={nativeBusy} onClick={runNativeSetup}>
              {nativeStatus?.state === "needs_approval"
                ? "I approved it — continue setup"
                : nativeStatus?.state === "failed"
                  ? "Retry Network Extension setup"
                  : "Install or update selected profile"}
            </Button>
            <Button
              variant="ghost"
              shortcut="onboarding.native-system"
              onClick={() => {
                void nativeOpenSystemSettings().catch((failure) => setError(describeFailure(failure)));
              }}
            >
              Open Network Extensions in System Settings
            </Button>
            <Button variant="ghost" shortcut="onboarding.sign-open" onClick={() => { void openSignDialog(); }}>
              Sign with my Apple credentials…
            </Button>
            {!compact && <p className="ui-field__hint">
              macOS lists only extensions that were activated by an already-signed app. An unsigned local build is never added to that list; install a signed build to see ordonnanz there.
            </p>}
            {(nativeDone || nativeStatus?.state === "activated") && (
              <>
                <Button variant="ghost" disabled={!selected || nativeBusy} onClick={() => setRemoveTarget("one")}>
                  Remove selected VPN entry
                </Button>
                <Button variant="ghost" shortcut="onboarding.remove-native" disabled={nativeBusy} onClick={() => setRemoveTarget("all")}>
                  Remove all native VPN entries and extension
                </Button>
              </>
            )}
            <Dialog open={removeTarget !== null} title="Remove native VPN setup?" onClose={() => setRemoveTarget(null)}
              footer={<DialogActions dismiss={
                <Button onClick={() => setRemoveTarget(null)}>Cancel</Button>
              } actions={
                <Button variant="primary" onClick={removeNativeSetup}>Remove</Button>
              } />}>
              {removeTarget === "one"
                ? `Remove the macOS VPN entry for ${selected}? The local profile and other VPN entries will stay.`
                : "Remove all ordonnanz VPN entries and deactivate the extension? Local profiles will stay. Native mode will switch to system proxy."}
            </Dialog>
            {nativeDone && (
              <p className="ui-field__hint" role="status">
                Native profile installed and mode set to Native macOS VPN profile.
              </p>
            )}
          </section>
          <aside className="permission-card permissions-native-summary" aria-label="Native VPN status">
            <header className="permission-card__header">
              <h3>Native VPN status</h3>
              <StatusBadge
                status={
                  nativeDone || nativeStatus?.state === "activated"
                    ? "supported"
                    : nativeStatus?.state === "failed"
                      ? "unavailable"
                      : "pending"
                }
              />
            </header>
            <dl className="routing-system-kv">
              <div><dt>Mode</dt><dd>Native macOS VPN profile (TUN)</dd></div>
              <div><dt>Selected profile</dt><dd>{selected || "—"}</dd></div>
              <div><dt>Extension</dt><dd>{nativeStatus?.state ? nativeStatus.state.replaceAll("_", " ") : "checking"}</dd></div>
              <div><dt>On demand</dt><dd>{wifiOnDemand ? "Wi-Fi" : "Off"}</dd></div>
              <div><dt>Core readiness</dt><dd>{nativeCoreReady ? "Ready" : "Unavailable"}</dd></div>
            </dl>
          </aside>
          </div>
        </Panel>
      )}
      <Dialog
        open={signOpen}
        title="Sign this build with your Apple credentials"
        guidance="The helper signs a staged copy with the identity and profiles you choose, verifies it, replaces the app, restarts the daemon and reopens ordonnanz. macOS may ask for administrator approval. Credentials are never stored or printed."
        onClose={() => {
          if (!signBusy) setSignOpen(false);
        }}
        footer={<DialogActions dismiss={
          <Button disabled={signBusy} shortcut="onboarding.sign-cancel" onClick={() => setSignOpen(false)}>Cancel</Button>
        } actions={
          <Button
              variant="primary"
              shortcut="onboarding.sign-submit"
              loading={signBusy}
              disabled={
                signBusy ||
                !signIdentity ||
                !signAppProfile.trim() ||
                !signExtensionProfile.trim()
              }
              onClick={() => { void submitSigning(); }}
            >
              Sign &amp; Relaunch
            </Button>
        } />}
      >
        <p>Signing replaces the app and restarts the daemon. Disconnect the VPN first.</p>
        {signingSetup &&
          (signingSetup.app_profiles.length === 0 ||
            signingSetup.extension_profiles.length === 0) && (
            <div className="connection-tip connection-tip--warning" role="note">
              <div className="connection-tip__body">
                <strong>How to create the two provisioning profiles</strong>
                <ContextHelp label="Provisioning profile setup steps">
                  <p className="ui-field__hint connection-tip__text">
                    Apple issues provisioning profiles from your developer account; they cannot be
                    generated locally or with sudo. The helper builds the local signing files and
                    embeds these profiles automatically once they exist.
                  </p>
                  <ol className="ui-field__hint">
                    <li>
                      Sign in at the Apple Developer portal with your Apple Developer Program
                      account, or add the account in Xcode Settings → Accounts.
                    </li>
                    <li>
                      Create these two App IDs under Certificates, Identifiers &amp; Profiles:
                      <ul>
                        <li>
                          <code>org.ordonnanz.desktop</code> with System Extension install, Network
                          Extensions (Packet Tunnel) and App Groups
                          (<code>group.org.ordonnanz.desktop</code>).
                        </li>
                        <li>
                          <code>org.ordonnanz.desktop.packet-tunnel</code> with Network Extensions
                          (Packet Tunnel) and App Groups
                          (<code>group.org.ordonnanz.desktop</code>).
                        </li>
                      </ul>
                    </li>
                    <li>
                      Create a macOS provisioning profile for each App ID using your Apple
                      Development or Developer ID Application certificate.
                    </li>
                    <li>
                      Download both profiles and double-click them to install, or choose the
                      downloaded files with the profile buttons above.
                    </li>
                    <li>
                      Click Refresh detected profiles, then Sign &amp; Relaunch.
                    </li>
                  </ol>
                </ContextHelp>
                <div className="permissions-actions">
                  <Button size="sm" onClick={() => { void openSigningTarget("identifiers"); }}>
                    Open App IDs
                  </Button>
                  <Button size="sm" onClick={() => { void openSigningTarget("profiles"); }}>
                    Open Provisioning Profiles
                  </Button>
                  <Button size="sm" onClick={() => { void openSigningTarget("xcode"); }}>
                    Open Xcode
                  </Button>
                  <Button size="sm" onClick={() => { void openSigningTarget("profiles_folder"); }}>
                    Open Profiles Folder
                  </Button>
                  <Button size="sm" onClick={() => { void refreshSigningSetup(); }}>
                    Refresh detected profiles
                  </Button>
                </div>
              </div>
            </div>
          )}
        <div className="settings-fields">
          <SelectField
            label="Signing identity"
            shortcut="onboarding.sign-identity"
            value={signIdentity}
            disabled={signIdentities.length === 0 || signBusy}
            essentialHint={signIdentities.length === 0}
            onChange={(event) => setSignIdentity(event.target.value)}
            hint={
              signIdentities.length === 0
                ? "No codesigning identity was found in your login keychain. Add an Apple Development or Developer ID Application certificate, then reopen this dialog."
                : "Choose your own Apple Development or Developer ID Application certificate."
            }
          >
            {signIdentities.length === 0 ? (
              <option value="">No signing identity available</option>
            ) : (
              signIdentities.map((identity) => (
                <option key={identity.id} value={identity.id}>
                  {identity.label}
                </option>
              ))
            )}
          </SelectField>
          <TextField
            label="App provisioning profile"
            shortcut="onboarding.sign-app-profile"
            value={signAppProfile}
            disabled={signBusy}
            onChange={(event) => setSignAppProfile(event.target.value)}
            hint="Profile for org.ordonnanz.desktop with System Extension install, Network Extension and App Groups capabilities."
          />
          <Button size="sm" disabled={signBusy} onClick={() => { void chooseSigningProfile("app"); }}>
            Choose app profile…
          </Button>
          <TextField
            label="Network Extension provisioning profile"
            shortcut="onboarding.sign-ext-profile"
            value={signExtensionProfile}
            disabled={signBusy}
            onChange={(event) => setSignExtensionProfile(event.target.value)}
            hint="Profile for org.ordonnanz.desktop.packet-tunnel with packet-tunnel-provider-systemextension and App Groups capabilities."
          />
          <Button size="sm" disabled={signBusy} onClick={() => { void chooseSigningProfile("extension"); }}>
            Choose extension profile…
          </Button>
        </div>
        {signError && <ErrorBanner message={signError} />}
        {signNotice && (
          <p className="ui-field__hint" role="status">{signNotice}</p>
        )}
      </Dialog>
      {otherCapabilities.length > 0 && (
        <Panel
          title="Other backend capabilities"
          shortcut="onboarding.other"
          guidance="Additional live capability flags reported by the daemon."
        >
          <ul className="connection-capabilities">
            {otherCapabilities.map((capability) => (
              <li key={capability.key}>
                <StatusBadge status={capabilityState(capability)} />
                <span className="ui-code" dir="ltr">
                  <TruncatedText text={capability.key} maxChars={40} dir="ltr" />
                </span>
                {capability.detail}
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
};
