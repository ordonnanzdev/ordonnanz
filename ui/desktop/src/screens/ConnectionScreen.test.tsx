import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { UiModeProvider } from "../uiMode";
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
          <ConnectionScreen {...props} />
        </UiModeProvider>
      </I18nProvider>
    </ThemeProvider>,
  );

const render = (props: Parameters<typeof ConnectionScreen>[0]) => renderInMode(props, "advanced");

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

  it("renders idle state with profile selection and connect action", () => {
    const html = render({ initialStatus: idle, initialProfiles: profiles, initialProxy: { running: false, mode: "tun", bind: null, port: null, protocols: ["http", "socks5"], detail: "not running" } });
    expect(html).toContain("Ready to connect");
    expect(html).toContain("Active profile");
    expect(html).toContain("work (proxy)");
    expect(html).toContain("Connect");
    expect(html).toContain("Traffic");
    expect(html).toContain("Profile test URL");
    expect(html).toContain("Advanced · Connection tests");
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
      expect(html).toContain("Test <bdi>work</bdi>");
      if (initialStatus.state === "active") {
        expect(html).toContain("Choose how to reach the profile server");
      }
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
    const html = render({
      initialStatus: active,
      initialAdvancedTestsOpen: true,
      initialProfiles: profiles,
      initialProxy: {
        running: true, mode: "system-proxy", bind: "127.0.0.1:2090", port: 2090,
        protocols: ["http", "socks5"], detail: "listening",
      },
    });
    expect(html).toContain("Connection tests");
    expect(html).toContain("Preset test URL");
    expect(html).toContain("Cloudflare 204 (HTTP)");
    expect(html).toContain("Test URL or UDP echo endpoint");
    for (const test of CONNECTION_QUICK_TESTS) {
      expect(html).toContain(test.label);
      expect(html).toContain(test.description.replaceAll("'", "&#x27;"));
    }
    expect(html).toContain("Test all");
    expect(html).toContain("New to network tests?");
    expect(html).toContain("built-in STUN round-trip");
    expect(html).toContain("udp://host:port");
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
    expect(html).toContain("two layers");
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
});
