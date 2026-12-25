import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { UiModeProvider } from "../uiMode";
import { DesktopLayoutProvider } from "../desktopLayout";
import type { StatusResponse } from "../bridge/types";

afterEach(() => {
  vi.unstubAllGlobals();
});
import {
  CONNECTION_QUICK_TESTS,
  ConnectionScreen,
  buildConnectionTestRequest,
  connectionHeadline,
  connectionPhase,
  connectionRouteCaption,
  connectionRouteKind,
  planRecoveryReconnect,
  reconcileCleanupError,
  preferredConnectionProfile,
} from "./ConnectionScreen";

const idle: StatusResponse = {
  state: "idle", profile: null, since: null, bytes_up: 0, bytes_down: 0,
  resolver: null, last_exit_reason: null, generation: 0,
};
const active: StatusResponse = {
  state: "active", profile: "work", since: 100, bytes_up: 1536, bytes_down: 4096,
  lifetime_bytes_up: 8192, lifetime_bytes_down: 16384, active_connections: 2,
  resolver: "captured-local", last_exit_reason: null, generation: 2,
};
const profiles = [
  { name: "work", path: "/tmp/work.ordn", group: "local", active: false, valid: true, outbound: "proxy" },
];

const renderInMode = (
  props: Parameters<typeof ConnectionScreen>[0],
  mode: "basic" | "advanced",
) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>
        <UiModeProvider initialMode={mode}>
          <DesktopLayoutProvider>
            <ConnectionScreen {...props} />
          </DesktopLayoutProvider>
        </UiModeProvider>
      </I18nProvider>
    </ThemeProvider>,
  );

const render = (props: Parameters<typeof ConnectionScreen>[0]) => renderInMode(props, "advanced");

const renderInLayout = (
  props: Parameters<typeof ConnectionScreen>[0],
  layout: "compact" | "detailed",
) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>
        <UiModeProvider initialMode="advanced">
          <DesktopLayoutProvider initialLayout={layout}>
            <ConnectionScreen {...props} />
          </DesktopLayoutProvider>
        </UiModeProvider>
      </I18nProvider>
    </ThemeProvider>,
  );

describe("connection control and status experience", () => {
  it("clears only recovered cleanup errors on a fresh status", () => {
    const pending = "Tunnel cleanup could not be confirmed. The core will retry automatically.";
    for (const code of ["ETUNNELCLEANUP", "EBUSY"]) {
      const error = `${code}: ${pending}`;
      expect(reconcileCleanupError(error, { ...idle, state: "stopping" })).toBe(error);
      expect(reconcileCleanupError(error, { ...active, last_exit_reason: pending })).toBe(error);
      expect(reconcileCleanupError(error, idle)).toBe(error);
      expect(reconcileCleanupError(error, active)).toBeNull();
      for (const last_exit_reason of ["down requested", "forced down", "Tunnel cleanup confirmed after automatic recovery"]) {
        expect(reconcileCleanupError(error, { ...idle, last_exit_reason })).toBeNull();
      }
    }
    expect(reconcileCleanupError("EBUSY: Profile locked", active)).toBe("EBUSY: Profile locked");
  });

  it("maps phases and headlines", () => {
    expect(connectionPhase(idle, null)).toBe("idle");
    expect(connectionPhase(idle, "up")).toBe("starting");
    expect(connectionPhase({ ...idle, state: "starting" }, null)).toBe("starting");
    expect(connectionPhase({ ...idle, state: "starting" }, "down")).toBe("stopping");
    expect(connectionPhase(active, "down")).toBe("stopping");
    expect(connectionPhase(active, "recover")).toBe("stopping");
    expect(connectionPhase({ ...active, state: "stopping" }, null)).toBe("stopping");
    expect(connectionPhase({ ...idle, state: "error" }, null)).toBe("error");
    expect(connectionHeadline("active")).toBe("Connected");
    expect(connectionHeadline("error")).toContain("needs attention");
    expect(
      preferredConnectionProfile(
        { ...idle, profile: null, last_profile: "work" },
        profiles,
      ),
    ).toBe("work");
    expect(
      preferredConnectionProfile(
        { ...idle, profile: "active-profile", last_profile: "work" },
        [...profiles, { name: "active-profile", path: "/tmp/a.ordn", group: "local", active: true, valid: true, outbound: "proxy" }],
      ),
    ).toBe("active-profile");
    expect(preferredConnectionProfile({ ...idle, last_profile: "missing" }, profiles)).toBe("work");
  });

  it("reserves the same phase line across connected and disconnected states", () => {
    const idleHtml = renderInLayout({ initialStatus: idle, initialProfiles: profiles }, "detailed");
    const activeHtml = renderInLayout({ initialStatus: active, initialProfiles: profiles }, "detailed");
    expect(idleHtml).toContain('class="connection-phase"');
    expect(idleHtml).toContain("Ready to connect");
    expect(activeHtml).toContain('class="connection-phase" aria-hidden="true"');
  });

  it("renders idle state with profile selection and connect action", () => {
    const html = render({ initialStatus: idle, initialProfiles: profiles, initialProxy: { running: false, mode: "tun", bind: null, port: null, protocols: ["http", "socks5"], detail: "not running" } });
    expect(html).toContain("Ready to connect");
    expect(html).toContain("Active profile");
    expect(html).toContain("work (proxy)");
    expect(html).toContain("Connect");
    expect(html).toContain("Traffic");
    expect(html).toContain("Profile test URL");
    expect(html).toContain("<summary>Connection tests</summary>");
    expect(html).not.toContain("Test all");
    expect(html.indexOf('data-shortcut="connection.group"')).toBeLessThan(html.indexOf('data-shortcut="connection.profile"'));
  });

  it("tests the selected profile below power before and after connecting", () => {
    expect(buildConnectionTestRequest("url", " https://example.com/ ", "work")).toEqual({
      kind: "url", url: "https://example.com/", profile: "work", timeout_secs: 10,
    });
    for (const initialStatus of [idle, active]) {
      const html = render({ initialStatus, initialProfiles: profiles });
      expect(html.indexOf("Profile test URL")).toBeGreaterThan(html.indexOf('data-shortcut="connection.power"'));
      expect(html).toMatch(/<button(?![^>]*disabled)[^>]*><span>Test URL &amp; ping/);
      expect(html).not.toContain("Choose how to reach the profile server");
    }
    for (const state of ["starting", "stopping", "idle"]) {
      const html = render({ initialStatus: { ...idle, state }, initialProfiles: state === "idle" ? [] : profiles });
      expect(html).toMatch(/<button[^>]*disabled[^>]*><span>Test URL &amp; ping/);
    }
  });

  it("offers beginner-friendly URL/ping, TCP/UDP speed and DNS tests", () => {
    expect(CONNECTION_QUICK_TESTS.map((test) => test.label)).toEqual([
      "URL / Ping",
      "TCP download",
      "TCP upload",
      "UDP download",
      "UDP upload",
      "DNS test",
    ]);
    expect(buildConnectionTestRequest("url", "https://example.com/")).toEqual({
      kind: "url",
      url: "https://example.com/",
      timeout_secs: 10,
    });
    expect(buildConnectionTestRequest("udp_download", "https://example.com/")).toEqual({
      kind: "udp_download",
      timeout_secs: 15,
    });
    expect(buildConnectionTestRequest("udp_upload", "udp://127.0.0.1:7")).toEqual({
      kind: "udp_upload",
      url: "udp://127.0.0.1:7",
      timeout_secs: 15,
    });
    expect(buildConnectionTestRequest("dns", "https://example.com/")).toEqual({
      kind: "dns",
      timeout_secs: 10,
    });
    const expanded: Parameters<typeof ConnectionScreen>[0] = {
      initialStatus: active,
      initialAdvancedTestsOpen: true,
      initialProfiles: profiles,
      initialProxy: {
        running: true, mode: "system-proxy", bind: "127.0.0.1:2090", port: 2090,
        protocols: ["http", "socks5"], detail: "listening",
      },
    };
    const html = render(expanded);
    expect(html).toContain("Connection tests");
    expect(html).toContain("Preset test URL");
    expect(html).toContain(">Cloudflare 204 (HTTP)</option>");
    expect(html).toContain("Test URL / UDP endpoint");
    for (const test of CONNECTION_QUICK_TESTS) {
      expect(html).toContain(test.label);
      expect(html).not.toContain(test.description.replaceAll("'", "&#x27;"));
    }
    expect(html).toContain("Test all");
    expect(html).not.toContain("New to network tests?");
    expect(html).not.toContain("built-in STUN round-trip");
    expect(html).toContain("udp://host:port");

    vi.stubGlobal("window", { localStorage: { getItem: () => "detailed" } });
    const detailed = render(expanded);
    expect(detailed).toContain("New to network tests?");
    expect(detailed).toContain("Cloudflare 204 (HTTP) — http://cp.cloudflare.com/");
    for (const test of CONNECTION_QUICK_TESTS) {
      expect(detailed).toContain(test.description.replaceAll("'", "&#x27;"));
    }
  });

  it("renders active state with metrics, proxy status and disconnect control", () => {
    const html = render({
      initialStatus: active,
      initialProfiles: profiles,
      initialProxy: { running: true, mode: "system-proxy", bind: "127.0.0.1:2090", port: 2090, protocols: ["http", "socks5"], detail: "listening" },
      initialCapabilities: [
        { key: "connection.tun", supported: true, detail: "Linux helper" },
        { key: "connection.system_proxy", supported: true, detail: "macOS networksetup" },
      ],
    });
    expect(html).not.toContain("every leak invariant passed");
    expect(html).toContain("1.5 KiB");
    expect(html).toContain("4 KiB");
    expect(html).toContain("8 KiB");
    expect(html).toContain("16 KiB");
    expect(html).toContain("Uploaded (session)");
    expect(html).toContain("Lifetime uploaded");
    expect(html).toContain("Open connections");
    expect(html).toContain("2 / 384");
    expect(html).toContain("system-proxy");
    expect(html).toContain("127.0.0.1:2090");
    expect(html).toContain("Disconnect");
    expect(html).toContain("Linux helper");
  });

  it("offers Disconnect while waiting to reconnect", () => {
    const html = render({
      initialStatus: {
        ...idle,
        state: "error",
        profile: "work",
        reconnect_pending: true,
        last_exit_reason: "Waiting for DNS to resolve the VPN server",
      },
      initialProfiles: profiles,
    });
    expect(html).toContain("Reconnecting automatically");
    expect(html).toContain("Waiting for DNS to resolve the VPN server");
    expect(html).toMatch(/data-shortcut="connection.power"><span>Disconnect<\/span><\/button>/);
    expect(html).toMatch(/<button(?![^>]*disabled)[^>]*><span>Emergency recovery/);
  });

  it.each(["Macintosh", "Windows NT 10.0", "X11; Linux x86_64"])(
    "keeps emergency recovery available in each connection phase on %s",
    (userAgent) => {
      vi.stubGlobal("navigator", { userAgent });
      for (const state of ["idle", "starting", "active", "stopping", "error"] as const) {
        const html = render({ initialStatus: { ...active, state }, initialProfiles: profiles });
        expect(html).toMatch(/<button(?![^>]*disabled)[^>]*><span>Emergency recovery/);
      }
    },
  );

  it("shows real startup work and elapsed time without claiming the profile is active", () => {
    for (const [startup_stage, label] of [
      ["server", "Resolving the VPN server"],
      ["routes", "Installing tunnel routes"],
      ["resolver", "Starting the local DNS resolver"],
      ["readiness", "Checking the VPN connection"],
      ["dns_reply", "Waiting for a DNS answer"],
      ["server_reply", "Waiting for the VPN server"],
      ["invariants", "Checking tunnel safeguards"],
      ["system_proxy", "Applying system proxy settings"],
    ]) {
      const html = render({
        initialStatus: { ...idle, state: "starting", profile: "work", since: 100, startup_stage },
        initialProfiles: profiles,
      });
      expect(html).toContain(label);
      expect(html).toContain("Elapsed");
      expect(html).not.toContain("Active profile:");
      expect(html).toContain("Cancel connection");
    }
    const html = render({ initialStatus: { ...active, startup_stage: "dns_reply" }, initialProfiles: profiles });
    expect(html).not.toContain("Waiting for a DNS answer");
  });

  it("shows live starting state and disables conflicting actions", () => {
    const html = render({
      initialStatus: { ...idle, state: "starting", profile: "work", since: 100 },
      initialProfiles: profiles,
    });
    expect(html).toContain("Connecting");
    expect(html).toContain("Cancel connection");
    expect(html).toContain("Emergency recovery");
    expect(html).toMatch(/<button[^>]*data-shortcut="connection.power"><span>Cancel connection/);
    expect(html).not.toContain("Connected; every leak invariant passed");
    expect(html).toContain('disabled=""');
  });

  it("allows Optimizer only to connect without any VPN profile", () => {
    const html = render({
      initialStatus: idle,
      initialProfiles: [],
      initialMode: "optimizer",
      initialCapabilities: [
        { key: "connection.tun", supported: true, detail: "TUN ready" },
        { key: "connection.optimizer", supported: true, detail: "Optimizer ready" },
      ],
      initialProxy: {
        running: false, mode: "optimizer", bind: null, port: null,
        protocols: ["http", "socks5"], detail: "not running",
      },
    });
    expect(html).toContain("Optimizer only");
    expect(html).toContain("Optimizer only routes directly and needs no VPN profile or server.");
    expect(html).toContain("Optimizer only needs no VPN profile.");
    expect(html).toMatch(/<button[^>]*data-shortcut="connection\.power"[^>]*><span>Connect<\/span>/);
  });

  it("places the core update offer at the bottom of Connection with version and size", () => {
    const html = render({
      initialStatus: idle,
      initialProfiles: profiles,
      initialCoreUpdate: {
        app_version: "0.2.0",
        bundled_version: "0.2.0",
        bundled_bytes: 4096,
        running_version: "0.1.0",
        running_bytes: 2048,
        core_running: true,
        running_core_stale: true,
        running_core_managed: true,
        installed_core_present: false,
        installed_version: null,
        installed_bytes: null,
        installed_core_stale: false,
        update_available: true,
        can_apply: true,
        detail: null,
      },
    });
    const notice = html.indexOf('aria-label="Core update"');
    expect(notice).toBeGreaterThan(-1);
    expect(notice).toBeGreaterThan(html.indexOf('data-shortcut="connection.traffic"'));
    expect(html).toContain("Update app core");
    expect(html).toContain("0.1.0");
    expect(html).toContain("0.2.0");
    expect(html).toContain("Update core");
  });

  it("renders error and empty-profile states honestly", () => {
    const errorHtml = render({
      initialStatus: { ...idle, state: "error", last_exit_reason: "not connected; failing invariants: [LI-11]; torn down" },
      initialProfiles: [],
    });
    expect(errorHtml).toContain("Connection needs attention. Check the core and network settings.");
    expect(errorHtml).toContain("Emergency recovery");
    expect(errorHtml).toContain("No valid profiles");
    expect(errorHtml).toContain("LI-11");
  });

  it("renders composite connection modes, conflict tips and dismiss control", () => {
    const capabilities = [
      { key: "connection.tun", supported: true, detail: "Linux helper available" },
      { key: "connection.system_proxy", supported: true, detail: "macOS system proxy available" },
    ];
    const html = render({
      initialStatus: idle,
      initialProfiles: profiles,
      initialProxy: {
        running: false, mode: "tun+system-proxy", bind: null, port: null,
        protocols: ["http", "socks5"], detail: "not running",
      },
      initialCapabilities: capabilities,
    });
    expect(html).toContain("Connection mode");
    expect(html).toContain("TUN only");
    expect(html).toContain("TUN + system proxy");
    expect(html).toContain("TUN + local proxy");
    expect(html).toContain("System proxy (proxy only)");
    expect(html).toContain("Local proxy only");
    expect(html).toContain("TUN and system proxy are both active");
    expect(html).toContain("If apps are proxied twice, switch to TUN only or System proxy only.");
    expect(html).toContain("show this tip again");
    expect(html).toContain("Linux helper available");
    expect(html).toContain("macOS system proxy available");

    const dismissed = render({
      initialStatus: idle,
      initialProfiles: profiles,
      initialProxy: {
        running: false, mode: "tun+system-proxy", bind: null, port: null,
        protocols: ["http", "socks5"], detail: "not running",
      },
      initialCapabilities: capabilities,
      initialDismissedTips: ["connection:tun+system-proxy"],
    });
    expect(dismissed).not.toContain("TUN and system proxy are both active");
  });

  it("shows capability warnings for unavailable modes and locks mode while active", () => {
    const unavailable = render({
      initialStatus: idle,
      initialProfiles: profiles,
      initialProxy: {
        running: false, mode: "tun", bind: null, port: null,
        protocols: ["http", "socks5"], detail: "not running",
      },
      initialCapabilities: [
        { key: "connection.tun", supported: false, detail: "signed extension provider missing" },
      ],
      initialDismissedTips: ["connection:tun"],
    });
    expect(unavailable).not.toContain("TUN only mode");
    expect(unavailable).toContain("TUN is unavailable in this daemon session");
    expect(unavailable).toContain("signed extension provider missing");

    const activeHtml = render({
      initialStatus: active,
      initialProfiles: profiles,
      initialProxy: {
        running: true, mode: "system-proxy", bind: "127.0.0.1:2090", port: 2090,
        protocols: ["http", "socks5"], detail: "listening",
      },
      initialMode: "system-proxy",
    });
    expect(activeHtml).toContain("Disconnect before changing connection mode.");
    expect(activeHtml).toMatch(/<select[^>]*disabled=""/);
    expect(activeHtml).toContain("Local proxy only");
  });

  it("restricts active-profile options and local profile actions to the selected group", () => {
    const groupedProfiles = [
      profiles[0],
      { name: "wave-1", path: "/tmp/wave-1.ordn", group: "wave", active: false, valid: true, outbound: "example" },
      { name: "wave-2", path: "/tmp/wave-2.ordn", group: "wave", active: false, valid: false, error: "Unsupported profile type" },
    ];
    const initialGroups = [
      { name: "local", count: 1, active: false },
      { name: "wave", count: 2, active: false, subscription_managed: true },
      { name: "empty", count: 0, active: false },
    ];
    const local = render({ initialStatus: idle, initialProfiles: groupedProfiles, initialGroups });
    expect(local).toContain("Import profile");
    expect(local).toContain("Export profile");
    expect(local).toContain("empty · Local");
    expect(local).not.toContain("wave-1 (example)");

    const subscription = render({
      initialStatus: { ...idle, last_profile: "wave-1" },
      initialProfiles: groupedProfiles,
      initialGroups,
    });
    expect(subscription).toContain("wave · Subscription");
    expect(subscription).toContain("wave-1 (example)");
    expect(subscription).toContain("Unsupported profile type");
    expect(subscription).not.toContain("work (proxy)");
    expect(subscription).not.toContain("Import profile");
    expect(subscription).not.toContain("Export profile");
  });

  it("keeps group selection and traffic available in Basic UI", () => {
    const html = renderInMode(
      {
        initialStatus: { ...idle, last_profile: "work" },
        initialProfiles: profiles,
        initialProxy: {
          running: false, mode: "system-proxy", bind: null, port: null,
          protocols: ["http", "socks5"], detail: "not running",
        },
      },
      "basic",
    );
    expect(html).toContain("Connection mode");
    expect(html).toContain("System proxy only");
    expect(html).toContain("show this tip again");
    expect(html).toContain("Last connected profile remembered: work");
    expect(html).toContain("Groups");
    expect(html).not.toContain("Assign selected profile to group");
    expect(html).not.toContain("New group");
    expect(html).not.toContain("Add group");
    expect(html).not.toContain("Quick actions");
    expect(html).toContain("Traffic");
    expect(html).toContain("Uploaded");
    expect(html).toContain("Downloaded");
    expect(html).toContain("Active duration");
    expect(html).toContain("Runtime generation");
    expect(html).not.toContain("Backend readiness");
  });

  it("shows live traffic metrics in Basic UI mode while active", () => {
    const html = renderInMode(
      {
        initialStatus: {
          ...active,
          session_bytes_by_decision: {
            proxy: { up: 256, down: 2048 }, direct: { up: 512, down: 1024 }, blocked: { up: 0, down: 0 },
          },
        },
        initialProfiles: profiles,
        initialProxy: {
          running: true, mode: "system-proxy", bind: "127.0.0.1:2090", port: 2090,
          protocols: ["http", "socks5"], detail: "listening",
        },
      },
      "basic",
    );
    expect(html).toContain("Traffic Proxy");
    expect(html).toContain("Traffic Direct");
    expect(html).toContain("256 B");
    expect(html).toContain("512 B");
    expect(html).toContain("1.5 KiB");
    expect(html).toContain("4 KiB");
    expect(html).not.toContain("Quick actions");
    expect(html).toContain("Refresh");
    expect(html).not.toContain("Backend readiness");
  });

  it("keeps Connected visible alongside startup DNS warnings", () => {
    const unresolved = renderInMode(
      { initialStatus: { ...active, startup_dns_warning: "no_usable_answer" } }, "basic",
    );
    expect(unresolved).toContain(">Connected<");
    expect(unresolved).toContain("DNS warning");
    expect(unresolved).toContain("Websites may fail to open by name");

    const partial = render({
      initialStatus: { ...active, startup_dns_warning: "some_names_unresolved" },
    });
    expect(partial).toContain(">Connected<");
    expect(partial).toContain("Your provider may filter those names");

    const suspicious = render({
      initialStatus: { ...active, startup_dns_warning: "unexpected_address" },
    });
    expect(suspicious).toContain("filtering or a modified DNS response");
    expect(render({ initialStatus: { ...idle, startup_dns_warning: "unexpected_address" } }))
      .not.toContain("DNS warning");
  });

  it("keeps the most recent session's traffic visible after disconnect, including zero bytes", () => {
    const html = render({
      initialStatus: {
        ...idle,
        bytes_up: 192,
        bytes_down: 768,
        session_bytes_by_decision: {
          proxy: { up: 192, down: 768 }, direct: { up: 0, down: 0 }, blocked: { up: 0, down: 0 },
        },
      },
    });
    const proxy = html.match(/<section[^>]*aria-label="Traffic Proxy"[^>]*>.*?<\/section>/)?.[0];
    const direct = html.match(/<section[^>]*aria-label="Traffic Direct"[^>]*>.*?<\/section>/)?.[0];
    expect(proxy).toContain("192 B");
    expect(proxy).toContain("768 B");
    expect(direct?.match(/>0 B</g)).toHaveLength(2);
  });

  it("preselects the remembered last connected profile when idle", () => {
    const html = renderInMode(
      {
        initialStatus: { ...idle, last_profile: "work" },
        initialProfiles: [
          { name: "other", path: "/tmp/other.ordn", group: "local", active: false, valid: true, outbound: "proxy" },
          profiles[0],
        ],
        initialProxy: {
          running: false, mode: "tun", bind: null, port: null,
          protocols: ["http", "socks5"], detail: "not running",
        },
      },
      "basic",
    );
    expect(html).toContain('<option value="work" selected="">');
    expect(html).toContain("Last connected profile remembered: work");
  });

  it("hides the native macOS VPN mode and its tip on Linux and Windows", () => {
    const props = {
      initialStatus: { ...idle, last_profile: "work" },
      initialProfiles: profiles,
      initialProxy: {
        running: false, mode: "tun", bind: null, port: null,
        protocols: ["http", "socks5"], detail: "not running",
      },
      initialCapabilities: [
        { key: "connection.tun", supported: true, detail: "TUN ready" },
        { key: "connection.system_proxy", supported: true, detail: "Proxy ready" },
      ],
      initialMode: "native",
    };
    for (const userAgent of [
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    ]) {
      vi.stubGlobal("navigator", { userAgent });
      const html = renderInMode(props, "basic");
      expect(html).not.toContain('value="native"');
      expect(html).not.toContain("Native macOS VPN profile (TUN)");
      expect(html).not.toContain("Open System Settings");
    }
    vi.stubGlobal("navigator", {
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    });
    const macHtml = renderInMode(props, "basic");
    expect(macHtml).toContain('<option value="native"');
    expect(macHtml).toContain("Native macOS VPN profile (TUN)");
    vi.unstubAllGlobals();
  });

  it("keeps the dashboard controls and details inspector available in both layouts", () => {
    for (const layout of ["compact", "detailed"] as const) {
      const html = renderInLayout({
        initialStatus: {
          ...active,
          session_bytes_by_decision: {
            proxy: { up: 256, down: 2048 }, direct: { up: 512, down: 1024 }, blocked: { up: 0, down: 0 },
          },
          post_quantum: {
            key_exchange: "hybrid", authentication: "classical", protocol: "vless",
            downgraded: false, policy: "warn",
          },
        },
        initialProfiles: profiles,
        initialProxy: {
          running: true, mode: "system-proxy", bind: "127.0.0.1:2090", port: 2090,
          protocols: ["http", "socks5"], detail: "listening",
        },
      }, layout);
      expect(html).toContain('data-shortcut="connection.power"');
      expect(html).toContain('data-shortcut="connection.refresh"');
      expect(html).toContain('data-shortcut="connection.group"');
      expect(html).toContain('data-shortcut="connection.profile"');
      expect(html).toContain("Import profile");
      expect(html).toContain("Export profile");
      expect(html).toContain("Emergency recovery");
      expect(html).toContain("Connection mode");
      expect(html).toContain("Network testing");
      expect(html).toContain("Profile test URL");
      expect(html).toContain("Live traffic");
      expect(html).toContain("Session details");
      expect(html).toContain("Connection security");
      expect(html).toContain("Key exchange");
      expect(html).toContain("Peer authentication");
      expect(html).toContain("Hybrid verified");
      expect(html).toContain("Classical");
      expect(html).toContain("Open connections");
      expect(html).toContain("Runtime generation");
      expect(html).toContain("id=\"connection-session-details\"");
      expect(html).toContain("Pinned");
      expect(html).toContain(">Close<");
      expect(html).toContain('data-icon="monitor"');
      expect(html).toContain('data-icon="shield"');
      expect(html).toContain('data-icon="globe"');
      expect(html).not.toMatch(/[▣⬡◎▥]/);
      expect(html).not.toMatch(/protected/i);
    }
  });

  it("describes routes honestly for disconnected, connected, proxy-only and optimizer states", () => {
    expect(connectionRouteKind("tun")).toBe("tunnel");
    expect(connectionRouteKind("system-proxy")).toBe("proxy");
    expect(connectionRouteKind("optimizer")).toBe("direct");
    expect(connectionRouteKind("unknown-mode")).toBe("unknown");
    expect(connectionRouteCaption({ kind: "tunnel", phase: "idle", waitingToReconnect: false, unreachable: false }))
      .toContain("Not connected");
    expect(connectionRouteCaption({ kind: "tunnel", phase: "active", waitingToReconnect: false, unreachable: false }))
      .toContain("Tunnel route is active");
    expect(connectionRouteCaption({ kind: "proxy", phase: "active", waitingToReconnect: false, unreachable: false }))
      .toContain("other apps connect directly");
    expect(connectionRouteCaption({ kind: "direct", phase: "active", waitingToReconnect: false, unreachable: false }))
      .toContain("without a VPN tunnel");
    expect(connectionRouteCaption({ kind: "unknown", phase: "active", waitingToReconnect: false, unreachable: false }))
      .toContain("unknown");
    expect(connectionRouteCaption({ kind: "tunnel", phase: "error", waitingToReconnect: true, unreachable: false }))
      .toContain("Reconnecting automatically");

    const idleHtml = renderInLayout({ initialStatus: idle, initialProfiles: profiles }, "detailed");
    expect(idleHtml).toContain("Not connected. No traffic is routed through a tunnel.");
    expect(idleHtml).toContain("Connect to see live traffic");
    expect(idleHtml).toContain("Disconnected");

    const proxyHtml = renderInLayout({
      initialStatus: active,
      initialProfiles: profiles,
      initialProxy: {
        running: true, mode: "system-proxy", bind: "127.0.0.1:2090", port: 2090,
        protocols: ["http", "socks5"], detail: "listening",
      },
    }, "detailed");
    expect(proxyHtml).toContain("Proxy-only mode: apps that use the local proxy");
    expect(proxyHtml).not.toContain("Protected");

    const optimizerHtml = renderInLayout({
      initialStatus: { ...active, profile: null },
      initialProfiles: [],
      initialMode: "optimizer",
    }, "detailed");
    expect(optimizerHtml).toContain("Optimizer only routes every flow directly without a VPN tunnel.");
  });

  it("renders calm logical route lanes and mode-aware flow metadata without claiming traffic while idle", () => {
    const idleHtml = renderInLayout({ initialStatus: idle, initialProfiles: profiles }, "detailed");
    expect(idleHtml).toMatch(/class="connection-route connection-route--tunnel connection-route--idle"[^>]*data-flow-moving="false"/);
    expect(idleHtml).toContain('data-flow-scope="tunnel"');
    expect(idleHtml).toContain('data-up-band="still"');
    expect(idleHtml).toContain("connection-route__lane connection-route__lane--up");
    expect(idleHtml).toContain("connection-route__lane connection-route__lane--down");
    expect(idleHtml).not.toContain("connection-route__packet");
    expect(idleHtml).toContain('data-packet-count="0"');
    expect(idleHtml).toContain("Upload");
    expect(idleHtml).toContain("Download");
    expect(idleHtml).toContain('class="connection-route__caption">Not connected. No traffic is routed through a tunnel.');

    const activeHtml = renderInLayout({
      initialStatus: { ...active, session_bytes_by_decision: null },
      initialProfiles: profiles,
    }, "detailed");
    expect(activeHtml).toContain("Awaiting traffic sample");
    expect(activeHtml).toContain('data-flow-moving="false"');

    const proxyHtml = renderInLayout({
      initialStatus: active,
      initialProfiles: profiles,
      initialMode: "system-proxy",
    }, "detailed");
    expect(proxyHtml).toContain("connection-route--proxy");
    expect(proxyHtml).toContain("Proxy-only mode: apps that use the local proxy");

    const css = readFileSync(new URL("./connection.css", import.meta.url), "utf8");
    expect(css).toContain("@keyframes connection-route-flow");
    expect(css).toContain("animation-direction: reverse");
    expect(css).toContain("animation-name: connection-route-flow");
    expect(css).toContain('data-packet-count="3"');
    expect(css).toMatch(/data-band="still"\] \{ display: none; \}/);
    const movingPacketRule = css.match(/\.connection-route\[data-flow-moving="true"\] \.connection-route__lane:not\(\[data-band="still"\]\) \.connection-route__packet \{([^}]+)\}/)?.[1];
    expect(movingPacketRule).toContain("animation-name: connection-route-flow");
    expect(movingPacketRule).not.toMatch(/\banimation\s*:/);
    expect(css).toContain("data-flow-paused");
    expect(css).toMatch(/prefers-reduced-motion: reduce[\s\S]*animation: none !important/);
    expect(css).toContain('theme-root[data-motion="reduced"]');
    expect(css).not.toContain("animation: all");
  });

  it("shows stopping and reconnecting transitions from actual backend state", () => {
    const stopping = renderInLayout({
      initialStatus: { ...active, state: "stopping" },
      initialProfiles: profiles,
    }, "detailed");
    expect(stopping).toContain("Disconnecting");
    expect(stopping).toContain("Stopping…");
    expect(stopping).toContain("Emergency recovery");

    const reconnecting = renderInLayout({
      initialStatus: {
        ...idle, state: "error", profile: "work", reconnect_pending: true,
        last_exit_reason: "Waiting for DNS to resolve the VPN server",
      },
      initialProfiles: profiles,
    }, "detailed");
    expect(reconnecting).toContain("Reconnecting");
    expect(reconnecting).toContain("Reconnecting automatically");
    expect(reconnecting).toContain("Reconnecting automatically; the route is not active yet.");
    expect(reconnecting).toContain("connection-route--reconnecting");

    const activePending = renderInLayout({
      initialStatus: { ...active, reconnect_pending: true },
      initialProfiles: profiles,
    }, "detailed");
    expect(activePending).not.toContain("connection-route--reconnecting");
    const stoppingPending = renderInLayout({
      initialStatus: { ...active, state: "stopping", reconnect_pending: true },
      initialProfiles: profiles,
    }, "detailed");
    expect(stoppingPending).not.toContain("connection-route--reconnecting");
  });

  it("plans the Emergency recovery reconnect target for profiles and Optimizer", () => {
    expect(planRecoveryReconnect({ ...idle, profile: "work", last_profile: "old" }, "selected", false))
      .toEqual({ reconnect: true, profile: "work" });
    expect(planRecoveryReconnect({ ...idle, last_profile: "work" }, "selected", false))
      .toEqual({ reconnect: true, profile: "selected" });
    expect(planRecoveryReconnect({ ...idle, last_profile: "work" }, "", false))
      .toEqual({ reconnect: true, profile: "work" });
    expect(planRecoveryReconnect(idle, "", false)).toEqual({ reconnect: false });
    expect(planRecoveryReconnect({ ...idle, profile: "work" }, "selected", true))
      .toEqual({ reconnect: true });
  });

  it("shows the pending recovery confirmation action with the owner prompt", () => {
    const html = renderInLayout({
      initialStatus: {
        ...idle,
        state: "error",
        profile: "work",
        recovery: {
          report_id: "recovery-1",
          outcome: "needs_confirmation",
          attempts: 1,
          pending_confirmations: 1,
          summary: "Auto Recovery found a problem that needs your confirmation before retrying.",
        },
      },
      initialProfiles: profiles,
    }, "detailed");
    expect(html).toContain("waiting for your confirmation");
    expect(html).toContain("Review and confirm");
  });

  it("keeps Basic simple while Advanced reveals genuine technical panels", () => {
    const activeStatus = {
      state: "active" as const,
      profile: "work",
      since: 1_700_000_000,
      bytes_up: 1024,
      bytes_down: 2048,
      lifetime_bytes_up: 4096,
      lifetime_bytes_down: 8192,
      generation: 2,
      resolver: "127.0.0.1:5353",
      last_exit_reason: null,
      last_profile: "work",
      active_connections: 1,
    };
    const capabilities = [{ key: "connection.tun", supported: true, detail: "TUN ready" }];
    const basic = renderInMode({
      initialStatus: activeStatus,
      initialProfiles: profiles,
      initialCapabilities: capabilities,
    }, "basic");
    expect(basic).not.toContain("Mode and identity");
    expect(basic).not.toContain("Backend readiness");
    const advanced = renderInMode({
      initialStatus: activeStatus,
      initialProfiles: profiles,
      initialCapabilities: capabilities,
    }, "advanced");
    expect(advanced).toContain("Mode and identity");
    expect(advanced).toContain("Backend readiness");
  });

  it("keeps Compact Connection novice-first with progressive details while exposing warnings", () => {
    const compact = renderInLayout({
      initialStatus: idle,
      initialProfiles: profiles,
      onNavigate: () => undefined,
    }, "compact");
    expect(compact).toContain('class="connection-disclosure connection-profile-disclosure"');
    expect(compact).not.toContain('connection-profile-disclosure" open=""');
    expect(compact).not.toContain('connection-mode-disclosure" open=""');
    expect(compact).not.toContain('connection-testing-disclosure" open=""');
    expect(compact).toContain('class="connection-quick-actions ui-action-surface"');
    expect(compact).toContain("Test URL &amp; ping");
    expect(compact).toContain("Open Network Testing");
    expect(compact).toContain("Export profile");
    expect(compact).toContain("Import profile");
    expect(compact).not.toMatch(/id="connection-session-details"[^>]*hidden=""/);
    expect(compact).toContain("Profile test URL");
    expect(compact).toContain("Emergency recovery");

    const detailed = renderInLayout({ initialStatus: idle, initialProfiles: profiles }, "detailed");
    expect(detailed).toContain('connection-profile-disclosure" open=""');
    expect(detailed).toContain('connection-mode-disclosure" open=""');
    expect(detailed).toContain('connection-testing-disclosure" open=""');

    const error = renderInLayout({
      initialStatus: { ...idle, state: "error", last_exit_reason: "not connected; failing invariants: [LI-11]; torn down" },
      initialProfiles: profiles,
    }, "compact");
    expect(error).toContain('connection-mode-disclosure" open=""');
    expect(error).toContain("Emergency recovery");
    expect(error).toContain("Connection needs attention");

    const noProfiles = renderInLayout({ initialStatus: idle, initialProfiles: [] }, "compact");
    expect(noProfiles).toContain('connection-profile-disclosure" open=""');
    expect(noProfiles).toContain("No valid profiles");
  });

  it("keeps the shared live traffic chart visible in Compact as well as Detailed", () => {
    const css = readFileSync(new URL("./connection.css", import.meta.url), "utf8");
    expect(css).toMatch(/\[data-layout="compact"\]\s*\.connection-live-traffic__chart[^{]*\{[^}]*block-size:\s*136px/s);
    expect(css).not.toMatch(/\[data-layout="compact"\][^{]*connection-live-traffic__chart[^{]*\{[^}]*display:\s*none/s);
    expect(css).toContain("background-image: linear-gradient");
    expect(css).toMatch(/connection-layout__body--details-open[^{]*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1.55fr\)/s);
    for (const layout of ["compact", "detailed"] as const) {
      const idleHtml = renderInLayout({ initialStatus: idle, initialProfiles: profiles }, layout);
      expect(idleHtml).toContain("connection-live-traffic__chart");
      expect(idleHtml).toContain('aria-label="No live traffic while disconnected"');
      expect(idleHtml).toContain("Connect to see live traffic");
      expect(idleHtml).toContain("connection-live-traffic__legend");
      expect(idleHtml).toContain("<dt>Download</dt>");
      expect(idleHtml).toContain("<dt>Upload</dt>");
      expect(idleHtml).toContain("<dt>Duration</dt>");
      expect(idleHtml).toContain("<dt>Latency</dt>");
      expect(idleHtml).not.toContain("<polyline");
      expect(idleHtml).toContain('<dd dir="ltr">0 B/s</dd>');
      expect(idleHtml).toContain('<dd dir="ltr">—</dd>');
      const activeHtml = renderInLayout({ initialStatus: active, initialProfiles: profiles }, layout);
      expect(activeHtml).toContain("Waiting for traffic samples…");
      expect(activeHtml).toContain("Live traffic");
      expect(activeHtml).not.toContain("<polyline");
    }
  });

  it("persists a collapsed session details inspector", () => {
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => key === "ordonnanz.desktop.connectionDetails" ? "closed" : null,
      },
    });
    const html = renderInLayout({ initialStatus: active, initialProfiles: profiles }, "detailed");
    expect(html).toMatch(/id="connection-session-details"[^>]*hidden=""/);
    vi.unstubAllGlobals();
  });
});
