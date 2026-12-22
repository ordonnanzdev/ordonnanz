import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import type { CapabilityView, ProxyStatusResponse } from "../daemonApi";
import { PermissionsScreen } from "./PermissionsScreen";

const MAC_USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36";
const LINUX_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36";
const WINDOWS_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

afterEach(() => {
  vi.unstubAllGlobals();
});

const usePlatform = (userAgent: string) => {
  vi.stubGlobal("navigator", { userAgent });
};

const capabilities: CapabilityView[] = [
  {
    key: "connection.tun",
    supported: false,
    detail: "macOS TUN requires the signed Network Extension provider and serve --ne-socket",
  },
  {
    key: "connection.system_proxy",
    supported: true,
    detail: "macOS system proxy via networksetup (HTTP, HTTPS and SOCKS) with snapshot restore",
  },
  { key: "integrations.remote_bind", supported: false, detail: "local-only control API" },
];

const stoppedProxy: ProxyStatusResponse = {
  running: false,
  mode: "system-proxy",
  bind: null,
  port: null,
  protocols: ["http", "https", "socks"],
  detail: "not running",
};

const render = (node: ReactNode) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>{node}</I18nProvider>
    </ThemeProvider>,
  );

describe("permissions and onboarding readiness", () => {
  it("shows live TUN and system-proxy capability state without faking support", () => {
    usePlatform(MAC_USER_AGENT);
    const html = render(
      <PermissionsScreen
        initialCapabilities={capabilities}
        initialProxy={stoppedProxy}
        onNavigate={() => undefined}
      />,
    );
    expect(html).toContain("TUN / full-device VPN");
    expect(html).toContain("System proxy mode");
    expect(html).toContain("macOS TUN requires the signed Network Extension provider");
    expect(html).toContain("unimplemented");
    expect(html).toContain("supported");
    expect(html).toContain("Local proxy is not running");
    expect(html).toContain("Other backend capabilities");
    expect(html).toContain("integrations.remote_bind");
    expect(html).toContain("Open Connection");
    expect(html).toContain("Open Profiles");
    expect(html).toContain("Native macOS VPN profile (TUN)");
    expect(html).toContain("What this computer can use");
    expect(html).not.toContain("Linux distribution setup");
    expect(html).not.toContain("On Linux, TUN mode requires the privileged helper");
  });

  it("shows Linux distribution readiness, helper authorization and Alpine/desktop-proxy limits", () => {
    usePlatform(LINUX_USER_AGENT);
    const linuxCapabilities: CapabilityView[] = [
      {
        key: "connection.tun",
        supported: true,
        detail: "Linux helper and TUN path ready; peer authorization uses SO_PEERCRED plus polkit org.ordonnanz.helper.manage (the first approval is remembered for your user)",
      },
      {
        key: "connection.system_proxy",
        supported: false,
        detail: "system proxy unsupported: no desktop session detected (XDG_CURRENT_DESKTOP is unset); use local-proxy mode or configure http_proxy/https_proxy/no_proxy manually",
      },
      {
        key: "connection.linux_helper",
        supported: true,
        detail: "Linux helper socket configured; SO_PEERCRED plus polkit org.ordonnanz.helper.manage authorize peers; the first approval is remembered for that user in /var/lib/ordonnanz-helper/authorized-uids so reconnects and disconnects do not prompt again; no setuid/sudo fallback",
      },
      {
        key: "connection.linux_tools",
        supported: true,
        detail: "Required network tools: ip and nft are available",
      },
      {
        key: "connection.linux_init",
        supported: true,
        detail: "OpenRC detected (Alpine style): dedicated ordonnanz daemon and ordonnanz-helper users; Alpine ships CLI/daemon/helper/server/MCP only, not the desktop GUI",
      },
      {
        key: "connection.linux_dns",
        supported: true,
        detail: "DNS capture uses the helper's nftables port-53/853 redirect to the tunnel gateway 10.0.0.1, so the unprivileged daemon does not prompt for resolver admin auth; a root-run daemon can also configure systemd-resolved, openresolv/resolvconf or a snapshotted /etc/resolv.conf with readback/restore",
      },
      {
        key: "connection.linux_profile",
        supported: true,
        detail: "1 app-managed Linux profile(s) ready; profiles are managed by ordonnanz and do not appear in GNOME/KDE NetworkManager VPN menus (no NetworkManager plugin is installed)",
      },
    ];
    const html = render(
      <PermissionsScreen
        initialCapabilities={linuxCapabilities}
        initialProxy={stoppedProxy}
        onNavigate={() => undefined}
      />,
    );
    expect(html).toContain("Linux distribution setup");
    expect(html).toContain("Helper and authorization");
    expect(html).toContain("Network tools");
    expect(html).toContain("Service manager and init system");
    expect(html).toContain("Tunneled DNS");
    expect(html).toContain("App-managed profiles");
    expect(html).toContain("polkit password prompt");
    expect(html).toContain("Alpine/OpenRC");
    expect(html).toContain("Alpine ships CLI, daemon, helper, server and MCP only");
    expect(html).toContain("Local proxy only");
    expect(html).toContain("NetworkManager VPN menus");
    expect(html).toContain("Auto-start and service control stay with systemd/OpenRC");
    expect(html).toContain("Refresh readiness");
    expect(html).toContain("supported");
    expect(html).toContain("unimplemented");
    expect(html).toContain("What this computer can use");
    expect(html).not.toContain("Native macOS VPN profile (TUN)");
    expect(html).not.toContain("macOS widgets");
    expect(html).not.toContain("Install or update selected profile");
    expect(html).not.toContain("Connect on demand over Wi-Fi");
    expect(html).not.toContain("Other backend capabilities");
  });

  it("hides Linux readiness on macOS and Windows and hides macOS setup on Windows", () => {
    const linuxCapabilities: CapabilityView[] = [
      {
        key: "connection.linux_helper",
        supported: true,
        detail: "Linux helper socket configured",
      },
    ];
    usePlatform(MAC_USER_AGENT);
    const macHtml = render(
      <PermissionsScreen
        initialCapabilities={[...capabilities, ...linuxCapabilities]}
        initialProxy={stoppedProxy}
      />,
    );
    expect(macHtml).toContain("Native macOS VPN profile (TUN)");
    expect(macHtml).toContain("Install or update selected profile");
    expect(macHtml).toContain("Connect on demand over Wi-Fi");
    expect(macHtml).toContain("Add a valid profile in Profiles first.");
    expect(macHtml).not.toContain("Sign &amp; Relaunch automatically");
    expect(macHtml).not.toContain("Linux distribution setup");

    usePlatform(WINDOWS_USER_AGENT);
    const windowsHtml = render(
      <PermissionsScreen
        initialCapabilities={[...capabilities, ...linuxCapabilities]}
        initialProxy={stoppedProxy}
      />,
    );
    expect(windowsHtml).not.toContain("Native macOS VPN profile (TUN)");
    expect(windowsHtml).not.toContain("Install or update selected profile");
    expect(windowsHtml).not.toContain("Connect on demand over Wi-Fi");
    expect(windowsHtml).not.toContain("Linux distribution setup");
    expect(windowsHtml).not.toContain("macOS administrator prompt");
    expect(windowsHtml).not.toContain("GNOME/KDE");
    expect(macHtml).not.toContain("Windows helper service");
  });

  it("shows native Windows helper setup only on Windows with missing and stopped actions", () => {
    usePlatform(WINDOWS_USER_AGENT);
    const missing = render(
      <PermissionsScreen
        initialCapabilities={capabilities}
        initialProxy={stoppedProxy}
        initialWindowsHelperStatus={{
          state: "missing",
          message: "The Windows helper service is not installed yet.",
        }}
      />,
    );
    expect(missing).toContain("Windows helper service");
    expect(missing).toContain("Install Windows helper");
    expect(missing).toContain("administrator approval prompt");
    expect(missing).toContain("TUN only already provides full-device VPN capture");
    expect(missing).toContain("No terminal or command window is needed");
    expect(missing).toContain("never need to open a terminal");
    expect(missing).not.toContain("Start Windows helper");

    const stopped = render(
      <PermissionsScreen
        initialCapabilities={capabilities}
        initialProxy={stoppedProxy}
        initialWindowsHelperStatus={{
          state: "stopped",
          message: "The Windows helper service is installed but stopped.",
        }}
      />,
    );
    expect(stopped).toContain("Start Windows helper");
    expect(stopped).toContain("Reinstall Windows helper");
    expect(stopped).not.toContain(">Install Windows helper<");

    usePlatform(MAC_USER_AGENT);
    const mac = render(
      <PermissionsScreen
        initialCapabilities={capabilities}
        initialProxy={stoppedProxy}
      />,
    );
    expect(mac).not.toContain("Windows helper service");
  });

  it("shows the live local mixed proxy listener when running", () => {
    const html = render(
      <PermissionsScreen
        initialCapabilities={capabilities}
        initialProxy={{
          running: true,
          mode: "system-proxy",
          bind: "127.0.0.1",
          port: 2090,
          protocols: ["http", "https", "socks"],
          detail: "applied",
        }}
      />,
    );
    expect(html).toContain("Local mixed proxy is running in system-proxy mode on 127.0.0.1:2090");
  });

  it("shows a retryable daemon-unavailable error and no fabricated readiness", () => {
    const html = render(
      <PermissionsScreen
        initialError="EUNAVAILABLE: missing socket — Start the ordonnanzd daemon (ordonnanzd serve), then retry."
      />,
    );
    expect(html).toContain("EUNAVAILABLE: missing socket");
    expect(html).toContain("ordonnanzd serve");
    expect(html).toContain("Retry");
    expect(html).not.toContain("supported");
  });
});
