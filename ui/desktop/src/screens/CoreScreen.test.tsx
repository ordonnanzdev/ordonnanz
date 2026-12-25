import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import type { CoreInstallStatus } from "../bridge/client";
import { baseSettingsResponse } from "../testFixtures";
import { CORE_SECTION_BUTTONS, CoreScreen } from "./CoreScreen";

afterEach(() => {
  vi.unstubAllGlobals();
});

const installedCore: CoreInstallStatus = {
  platform: "macos",
  binaries_dir: "/home/user/.local/bin",
  man_dir: "/home/user/.local/share/man",
  docs_dir: "/home/user/.local/share/doc/ordonnanz",
  binaries: [
    { name: "ordonnanz", installed: true, path: "/home/user/.local/bin/ordonnanz" },
    { name: "ordonnanzd", installed: true, path: "/home/user/.local/bin/ordonnanzd" },
    { name: "ordonnanz-helper", installed: true, path: "/home/user/.local/bin/ordonnanz-helper" },
    { name: "ordonnanz-server", installed: true, path: "/home/user/.local/bin/ordonnanz-server" },
    { name: "ordonnanz-mcp", installed: true, path: "/home/user/.local/bin/ordonnanz-mcp" },
  ],
  missing_binaries: [],
  installed: true,
  man_pages_installed: true,
  docs_installed: true,
  man_pages: [
    "man1/ordonnanz.1",
    "man1/ordonnanz-mcp.1",
    "man8/ordonnanzd.8",
    "man8/ordonnanz-helper.8",
    "man8/ordonnanz-server.8",
  ],
  doc_count: 18,
  path_entry: "/home/user/.local/bin",
  path_configured: false,
  path_targets: [
    { id: "zsh", label: "zsh", file: "/home/user/.zshrc", configured: false },
    { id: "bash", label: "bash", file: "/home/user/.bash_profile", configured: false },
  ],
  source_dir: "/Applications/ordonnanz.app/Contents/MacOS",
  source_missing: [],
  can_install: true,
};

const notInstalledCore: CoreInstallStatus = {
  ...installedCore,
  binaries: installedCore.binaries.map((binary) => ({ ...binary, installed: false })),
  missing_binaries: ["ordonnanz", "ordonnanzd", "ordonnanz-helper", "ordonnanz-server", "ordonnanz-mcp"],
  installed: false,
  man_pages_installed: false,
  docs_installed: false,
  path_configured: false,
};

const render = (core: CoreInstallStatus = installedCore, initial = baseSettingsResponse) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>
        <CoreScreen initial={initial} initialCoreStatus={core} />
      </I18nProvider>
    </ThemeProvider>,
  );

describe("desktop core screen", () => {
  it("shows tunnel capacities and the saved polling interval", () => {
    const html = render();
    expect(html).toContain("128 KiB of socket buffers");
    expect(html).toContain("768 KiB of queued data");
    expect(html).toContain("Save and reconnect");
    const initial = structuredClone(baseSettingsResponse);
    Object.assign(initial.settings.connection, {
      tun_tcp_buffer_kib: 16, tun_tcp_queue_chunks: 4, tun_poll_interval_ms: 20,
    });
    const tuned = render(installedCore, initial);
    expect(tuned).toContain("32 KiB of socket buffers");
    expect(tuned).toContain("96 KiB of queued data");
    for (const value of [16, 4, 20]) {
      expect(tuned).toContain(`<option value="${value}" selected=""`);
    }
  });

  it("keeps unsupported tuning fields out of older core settings", () => {
    const initial = structuredClone(baseSettingsResponse);
    delete initial.settings.connection.tun_poll_interval_ms;
    const html = render(installedCore, initial);
    expect(html).not.toContain("TCP queue depth");
    expect(html).toContain("Update the core");
  });

  it("shows adaptive and fixed download budgets and supports older tunnel settings", () => {
    const initial = structuredClone(baseSettingsResponse);
    const connection = initial.settings.connection;
    expect(render()).toContain("512 KiB more from the shared 4 MiB pool");
    connection.tun_adaptive_jitter = false;
    connection.tun_stream_buffer_mib = 8;
    const fixed = render(installedCore, initial);
    expect(fixed).toContain('value="fixed" selected=""');
    expect(fixed).toContain("256 KiB more from the shared 8 MiB pool");
    connection.tun_stream_buffer_mib = 0;
    expect(render(installedCore, initial)).toContain("Extra TCP buffering is off.");
    delete connection.tun_adaptive_jitter;
    delete connection.tun_stream_buffer_mib;
    const older = render(installedCore, initial);
    expect(older).toContain("TCP queue depth");
    expect(older).not.toContain("Shared TCP streaming buffer");
    expect(older).not.toContain("Network jitter management");
  });

  it("shows all six priority orders and restores defaults even when only priority changed", () => {
    const initial = structuredClone(baseSettingsResponse);
    const defaults = render(installedCore, initial);
    expect(defaults).toContain('value="playback_upload_download" selected=""');
    expect(defaults).toContain('value="strong" selected=""');
    expect(defaults).toContain('value="4" selected="">After 4 packets');
    expect(defaults).toMatch(/<button[^>]*disabled[^>]*><span>Restore tunnel defaults/);
    const connection = initial.settings.connection;
    for (const order of [
      "playback_upload_download", "playback_download_upload", "upload_playback_download",
      "upload_download_playback", "download_playback_upload", "download_upload_playback",
    ] as const) {
      connection.tun_priority = { order, strength: "moderate", normal_interval: 2 };
      const html = render(installedCore, initial);
      expect(html).toContain(`value="${order}" selected=""`);
      expect(html).toContain('value="moderate" selected=""');
      expect(html).toContain('value="2" selected="">After 2 packets');
      expect(html).not.toMatch(/<button[^>]*disabled[^>]*><span>Restore tunnel defaults/);
    }
    delete connection.tun_priority;
    const older = render(installedCore, initial);
    expect(older).not.toContain("Tunnel traffic priority");
    expect(older).toContain("Shared TCP streaming buffer");
  });

  it("shows the helper DNS timeout only on macOS", () => {
    for (const userAgent of ["Windows NT 10.0", "X11; Linux x86_64"]) {
      vi.stubGlobal("navigator", { userAgent });
      expect(render()).not.toContain("TUN DNS timeout");
    }
    vi.stubGlobal("navigator", { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" });
    expect(render()).toContain("TUN DNS timeout");
    expect(render()).toContain("5 seconds (default)");
  });

  it("renders installation status, core binaries, manuals and docs", () => {
    const html = render();
    expect(html).toContain("Core installation");
    expect(html).toContain("The core is installed for this user.");
    expect(html).toContain("/home/user/.local/bin");
    expect(html).toContain("/home/user/.local/share/man");
    expect(html).toContain("/home/user/.local/share/doc/ordonnanz");
    for (const binary of ["ordonnanz", "ordonnanzd", "ordonnanz-helper", "ordonnanz-server", "ordonnanz-mcp"]) {
      expect(html).toContain(binary);
    }
    expect(html).toContain("Manual pages: installed (5)");
    expect(html).toContain("Documentation: installed (18 pages)");
    expect(html).toContain("Reinstall / update core");
    expect(html).toContain("Uninstall core");
    expect(html).toMatch(/ui-dialog-actions__primary"><button[^>]*data-shortcut="core.install"[^>]*><span>Reinstall \/ update core<\/span>/);
    expect(html.indexOf("Uninstall core")).toBeLessThan(html.indexOf("Reinstall / update core"));
  });

  it("shows the PATH option only after core installation and offers zsh and bash", () => {
    const installed = render();
    expect(installed).toContain("Add core to PATH");
    expect(installed).toContain("zsh shell profile");
    expect(installed).toContain("/home/user/.zshrc");
    expect(installed).toContain("bash shell profile");
    expect(installed).toContain("/home/user/.bash_profile");
    expect(installed).toContain("Add to PATH (zsh)");
    expect(installed).toContain("Add to PATH (bash)");
    expect(installed).toContain("not configured");

    const pending = render(notInstalledCore);
    expect(pending).toContain("Install core");
    expect(pending).not.toContain("Uninstall core");
    expect(render({ ...notInstalledCore, can_uninstall: true })).toContain("Uninstall core");
    expect(pending).not.toContain("Add core to PATH");
    expect(pending).toContain("After installing the core, the PATH option appears here");
  });

  it("offers PATH removal only for a managed entry, before the existing PATH text", () => {
    const html = render({
      ...installedCore,
      path_configured: true,
      path_targets: installedCore.path_targets.map((target) => ({
        ...target, configured: true, can_remove: target.id === "zsh",
      })),
    });
    const row = html.match(/<li[^>]*class="core-path-target">.*?<\/li>/)?.[0] ?? "";
    expect(row).toContain('aria-label="Remove from PATH (zsh)"');
    expect(row.indexOf("Remove from PATH (zsh)")).toBeLessThan(row.indexOf("Already in PATH"));
    expect(html).not.toContain('aria-label="Remove from PATH (bash)"');
  });

  it("shows the Windows user environment PATH option on Windows", () => {
    const html = render({
      ...installedCore,
      platform: "windows",
      binaries_dir: "C:\\Users\\user\\AppData\\Local\\ordonnanz\\bin",
      path_entry: "C:\\Users\\user\\AppData\\Local\\ordonnanz\\bin",
      path_targets: [
        {
          id: "windows",
          label: "Windows user environment",
          file: "User PATH (HKCU\\Environment)",
          configured: false,
        },
      ],
    });
    expect(html).toContain("Windows user environment (PATH)");
    expect(html).toContain("User PATH (HKCU\\Environment)");
    expect(html).toContain("Add to PATH (Windows)");
    expect(html).not.toContain("zsh shell profile");
    expect(html).not.toContain("bash shell profile");
    expect(html).not.toContain("zsh or bash");
    expect(html).not.toMatch(/<option value="native"/);
  });

  it("hides native macOS mode and Windows PATH copy on Linux", () => {
    vi.stubGlobal("navigator", {
      userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    });
    const html = render({
      ...installedCore,
      platform: "linux",
      binaries_dir: "/home/user/.local/bin",
      path_entry: "/home/user/.local/bin",
      path_targets: [
        { id: "zsh", label: "zsh", file: "/home/user/.zshrc", configured: false },
        { id: "bash", label: "bash", file: "/home/user/.bashrc", configured: false },
      ],
    });
    expect(html).toContain("zsh shell profile");
    expect(html).toContain("bash shell profile");
    expect(html).not.toContain("Windows user environment (PATH)");
    expect(html).not.toContain("zsh or bash (or the Windows");
    expect(html).not.toMatch(/<option value="native"/);
    expect(html).not.toContain("Native macOS VPN profile");
    expect(html).not.toContain("Open System Settings");
  });

  it("shows native macOS connection mode only on macOS", () => {
    vi.stubGlobal("navigator", {
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    });
    const html = render();
    expect(html).toMatch(/<option value="native"/);
    expect(html).toContain("Native macOS VPN profile (TUN)");
  });

  it("reports missing source binaries honestly", () => {
    const html = render({
      ...notInstalledCore,
      can_install: false,
      source_missing: ["ordonnanz-helper"],
      source_dir: null,
    });
    expect(html).toContain("Missing source binaries:");
    expect(html).toContain("ordonnanz-helper");
    expect(html).toContain("Build the workspace core or install the desktop package");
  });

  it("renders every daemon-backed core settings section moved out of Settings", () => {
    const html = render();
    for (const section of CORE_SECTION_BUTTONS) {
      expect(html).toContain(`id="${section.id}"`);
    }
    expect(html).toContain("Tunnel or system-proxy mode and local listener options for the daemon core.");
    expect(html).toContain("Proxy buffer budget (8 KiB units)");
    expect(html).toContain("Testing defaults");
    expect(html).toContain("Service checks");
    expect(html).toContain("Custom provider parameters (JSON)");
    expect(html).toContain("Maximum retained lines");
    expect(html).toContain("API port metadata");
    expect(html).toContain("Allow remote control API binding");
    expect(html).toContain("Keep core running in background");
    expect(html).toContain("Reconnect automatically");
    expect(html).toContain("The core (ordonnanzd) is a separate background process");
    expect(html).toContain('aria-label="Core sections"');
    expect(html).toContain('aria-orientation="vertical"');
    expect(html).toContain('aria-label="Core sections selector"');
    expect(html).toContain('label="Runtime"');
    expect(html).toContain('label="Defaults"');
    expect(html).toContain('label="System"');
    expect(html).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="true"[^>]*>.*Install &amp; PATH<\/button>/);
  });
});
