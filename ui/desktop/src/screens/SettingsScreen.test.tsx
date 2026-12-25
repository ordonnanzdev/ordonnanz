import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { DesktopLayoutProvider } from "../desktopLayout";
import { ThemeProvider } from "../theme";
import type { SettingsDocument, SettingsResponse } from "../daemonApi";
import {
  BACKUP_SECTION_KEYS,
  SETTINGS_SECTION_BUTTONS,
  SettingsScreen,
  backupIsEncrypted,
  backupSectionsForPlatform,
  describeFailure,
  parseBackupJson,
  settingsSectionsForPlatform,
} from "./SettingsScreen";

const MAC_USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36";
const LINUX_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36";
const WINDOWS_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

beforeEach(() => {
  vi.stubGlobal("navigator", { userAgent: MAC_USER_AGENT });
});
afterEach(() => {
  vi.unstubAllGlobals();
});

const settings: SettingsDocument = {
  schema_version: 1,
  appearance: {
    theme_pack: "daylight",
    appearance: "system",
    accent: "gold",
    density: "comfortable",
    motion: "full",
    transparency: false,
    font_size: 14,
    font_family: "system",
  },
  locale: { language: "en", direction: "auto" },
  window: { close_to_tray: true, start_minimized: false, keep_core_running_in_background: false, auto_reconnect: true, tray_actions: ["show", "quit"] },
  connection: {
    mode: "tun",
    proxy_port: 2090,
    allow_lan: false,
    mtu: 1420,
    ipv6_policy: "block",
    allow_insecure_tls: false,
    max_connections: 384,
    linux_networkmanager_connectivity_workaround: false,
  },
  testing: {
    url: "https://www.gstatic.com/generate_204",
    timeout_secs: 10,
    concurrency: 4,
    service_checks: ["dns", "stun", "canary"],
  },
  subscriptions: { interval_secs: 3600, hwid: "", custom_params: {} },
  logging: { level: "info", hide_lines: "", max_lines: 5000 },
  integrations: { api_port: 8787, api_path: "/api", remote_bind: false },
  updates: { auto_check: true, channel: "stable" },
  native_surfaces: { target_profile: "", allow_actions: true, show_profile_name: true, refresh_minutes: 15, widget_icon: "app" },
  shortcuts: { enabled: true, show_hints: true, vim_keys: true, bindings: {} },
};

const response: SettingsResponse = {
  settings,
  capabilities: [
    { key: "connection.system_proxy", supported: false, detail: "Requires macOS networksetup or runtime-detected GNOME/KDE on Linux" },
    { key: "connection.tun", supported: true, detail: "Linux helper available" },
    { key: "integrations.remote_bind", supported: false, detail: "local-only control API" },
  ],
};

const render = () =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>
        <SettingsScreen initial={response} />
      </I18nProvider>
    </ThemeProvider>,
  );

describe("desktop settings screen", () => {
  it("renders app, window, locale, widget, backup and tip sections with validated inputs", () => {
    const html = render();
    for (const label of [
      "Appearance",
      "Window and tray",
      "Show in Dock",
      "Delete previous version",
      "Only when the window is visible",
      "Language",
      "macOS widgets &amp; controls",
      "Backup &amp; restore",
      "Tips",
    ]) {
      expect(html).toContain(label);
    }
    expect(html).toContain("Daylight");
    expect(html).toContain("High contrast");
    expect(html).toContain("secret");
    expect(html).toContain("Export backup");
    expect(html).toContain("Restore backup");
    expect(html).toContain("Settings sections to include");
    expect(html).toContain("Appearance and theme");
    expect(html).toContain("Connection defaults");
    expect(html).toContain("Subscription defaults");
    expect(html).toContain("Include secrets in backup");
    expect(html).toContain("Turn on to include subscription secrets such as HWID and custom parameters in the backup.");
    expect(html).toContain("Secrets are included only when you turn this option on.");
    expect(html).toContain("When this option is off, secrets are left out of the backup and restoring keeps your current local secrets.");
    expect(html).toContain("Encrypt backup with a passphrase");
    expect(html).toContain("Restore passphrase (encrypted backups)");
    expect(html).toContain("ChaCha20-Poly1305 with PBKDF2-HMAC-SHA256");
    expect(html).toContain("Closing the window hides the app in the tray and keeps it running");
    expect(html).toContain("Reconnect after a network interruption");
    expect(html).toContain("Auto Recovery");
    expect(html).toContain("Finds and fixes known local connection problems");
    expect(html).toContain("Before closing an app or stopping a service that uses the DNS port");
    expect(html).toContain("Interface mode");
    expect(html).toMatch(/<option value="basic"[^>]*>Basic<\/option>/);
    expect(html).toMatch(/<option value="advanced"[^>]*>Advanced<\/option>/);
    expect(html).toContain("Reset all Connection tips");
    expect(html).toContain("0 of 8 tips hidden on this page.");
    expect(html).not.toContain("Backups include secrets only when you choose.");
    expect(html).toContain("Settings sections");
    expect(SETTINGS_SECTION_BUTTONS.map((section) => section.label)).toContain("macOS widgets & controls");
    expect(SETTINGS_SECTION_BUTTONS.map((section) => section.label)).toContain("Linux desktop");
    expect(html).not.toContain("NetworkManager connectivity indicator workaround");
    expect(html).not.toContain("settings-linux");
    expect(html).toContain("Widget and control profile");
    expect(html).toContain("Active or last used profile");
    expect(html).toContain("Widget refresh interval");
    expect(html).toContain("samples traffic every second");
    expect(html).toContain("circular arrow on the widget");
    expect(html).toContain("Allow Connect and Disconnect from widgets and controls");
    expect(html).toContain("Show profile name on widget");
    expect(html).toContain("Widget icon");
    expect(html).toContain("top-right corner");
    expect(html).toContain("Custom image (widget only)");
    expect(html).toContain("macOS widgets and controls");
    const visibleSections = settingsSectionsForPlatform("macos");
    for (const section of visibleSections) {
      expect(html).toContain(`id="${section.id}"`);
    }
    expect(html).not.toContain('id="settings-linux"');
    for (const removed of [
      "Keep core running in background",
      "Reconnect automatically",
      "Proxy buffer budget (8 KiB units)",
      "Testing defaults",
      "Custom provider parameters",
      "API port metadata",
      "Preset test URL",
      "The core (ordonnanzd) is a separate background process",
    ]) {
      expect(html).not.toContain(removed);
    }
    for (const movedId of [
      "settings-connection",
      "settings-limits",
      "settings-testing",
      "settings-subscriptions",
      "settings-logging",
      "settings-integrations",
    ]) {
      expect(html).not.toContain(`id="${movedId}"`);
    }
  });

  it("renders tab-based sections with the first tab active by default", () => {
    const html = render();
    expect(html).toContain('role="tablist"');
    expect(html).toContain('aria-label="Settings sections"');
    expect(html).toContain('aria-orientation="vertical"');
    expect(html).toContain("ui-tabs--vertical");
    expect(html).toContain("Interface");
    expect(html).toContain("Security &amp; backup");
    expect(html).toContain("Help &amp; setup");
    expect(html).toContain('aria-label="Settings sections selector"');
    const tabs = [...html.matchAll(/<button[^>]*role="tab"/g)].map((match) => match[0]);
    const visibleSections = settingsSectionsForPlatform("macos");
    expect(tabs).toHaveLength(visibleSections.length);
    expect(html).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="true"[^>]*>Appearance<\/button>/);
    expect(html).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="false"[^>]*>Tips<\/button>/);
    for (const section of visibleSections) {
      expect(html).toContain(`>${section.label.replace("&", "&amp;")}</button>`);
    }
    const panels = [...html.matchAll(/<div[^>]*role="tabpanel"[^>]*>/g)].map((match) => match[0]);
    expect(panels).toHaveLength(visibleSections.length);
    const visible = panels.filter((panel) => !panel.includes("hidden"));
    expect(visible).toHaveLength(1);
    expect(visible[0]).toContain("settings-appearance-panel");
    expect(panels.find((panel) => panel.includes("settings-backup-panel"))).toContain("hidden");
    const css = readFileSync(new URL("./settings.css", import.meta.url), "utf8");
    expect(css).toContain(".settings-tabs");
    expect(css).not.toContain(".settings-grid");
    expect(css).not.toContain(".settings-section-actions");
    const uiCss = readFileSync(new URL("../components/ui.css", import.meta.url), "utf8");
    expect(uiCss).toContain(".ui-tabs__panel[hidden] { display: none; }");
  });

  it("shows the selected section panel when opened on another tab and falls back to the first", () => {
    const selected = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initial={response} initialSection="settings-backup" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(selected).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="true"[^>]*>Backup &amp; restore<\/button>/);
    expect(selected).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="false"[^>]*>Appearance<\/button>/);
    const panels = [...selected.matchAll(/<div[^>]*role="tabpanel"[^>]*>/g)].map((match) => match[0]);
    const visible = panels.filter((panel) => !panel.includes("hidden"));
    expect(visible).toHaveLength(1);
    expect(visible[0]).toContain("settings-backup-panel");
    expect(selected).toContain("Export backup");
    expect(selected).toContain("Include secrets in backup");
    const fallback = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initial={response} initialSection="settings-unknown" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(fallback).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="true"[^>]*>Appearance<\/button>/);
  });

  it("hides the Settings action footer when there are no unsaved changes", () => {
    const html = render();
    expect(html).not.toContain('aria-label="Settings changes"');
    expect(html).not.toContain('data-shortcut="settings.save"');
    expect(html).not.toContain('data-shortcut="settings.reset"');
  });

  it("parses and rejects backup documents and formats bridge failures", () => {
    const backup = parseBackupJson(JSON.stringify({ schema_version: 1, exported_at: null, settings }));
    expect("settings" in backup && backup.settings.appearance.theme_pack).toBe("daylight");
    expect(backupIsEncrypted(backup)).toBe(false);
    expect(() => parseBackupJson("{not json")).toThrow(/valid JSON/);
    expect(() => parseBackupJson(JSON.stringify({ schema_version: 2, settings }))).toThrow(/schema_version/);
    expect(() => parseBackupJson(JSON.stringify({ schema_version: 3, settings }))).toThrow(/schema_version/);
    expect(() => parseBackupJson(JSON.stringify({ schema_version: 1 }))).toThrow(/missing its settings/);
    const encrypted = parseBackupJson(JSON.stringify({
      schema_version: 2,
      exported_at: 1765800000,
      format: "ordonnanz-settings-backup",
      algorithm: "chacha20-poly1305",
      kdf: "pbkdf2-hmac-sha256",
      kdf_iterations: 120000,
      salt: "c2FsdHNhbHRzYWx0c2FsdA==",
      nonce: "bm9uY2Vub25jZQ==",
      ciphertext: "Y2lwaGVydGV4dA==",
    }));
    expect(backupIsEncrypted(encrypted)).toBe(true);
    if ("kdf_iterations" in encrypted) {
      expect(encrypted.kdf_iterations).toBe(120000);
    }
    expect(() => parseBackupJson(JSON.stringify({
      schema_version: 2,
      format: "ordonnanz-settings-backup",
      algorithm: "chacha20-poly1305",
      kdf: "pbkdf2-hmac-sha256",
      kdf_iterations: 120000,
      salt: "not base64!",
      nonce: "bm9uY2Vub25jZQ==",
      ciphertext: "Y2lwaGVydGV4dA==",
    }))).toThrow(/base64/);
    const withSections = parseBackupJson(JSON.stringify({ schema_version: 1, exported_at: null, settings, sections: ["appearance", "logging"] }));
    expect("sections" in withSections && withSections.sections).toEqual(["appearance", "logging"]);
    const withSecrets = parseBackupJson(JSON.stringify({ schema_version: 1, exported_at: null, settings, include_secrets: true }));
    expect("include_secrets" in withSecrets && withSecrets.include_secrets).toBe(true);
    expect(() => parseBackupJson(JSON.stringify({ schema_version: 1, settings, include_secrets: "yes" }))).toThrow(/include_secrets/);
    expect(describeFailure({ detail: { code: "EINVAL", message: "bad font size" } })).toBe("EINVAL: bad font size");
    expect(
      describeFailure({
        detail: {
          code: "EUNAVAILABLE",
          message: "missing socket",
          hint: "Start the ordonnanzd daemon (ordonnanzd serve), then retry.",
        },
      }),
    ).toBe(
      "EUNAVAILABLE: missing socket — Start the ordonnanzd daemon (ordonnanzd serve), then retry.",
    );
    expect(describeFailure(new Error("boom"))).toBe("boom");
  });

  it("renders English labels in RTL when layout direction is set to RTL", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider initialLanguage="en" initialDirection="rtl">
          <SettingsScreen
            initial={{
              ...response,
              settings: { ...settings, locale: { language: "en", direction: "rtl" } },
            }}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain('dir="rtl"');
    expect(html).toContain('lang="en"');
    expect(html).toContain("Appearance");
    expect(html).toContain("Reset");
  });

  it("hides macOS-only widget options and backup sections on Linux and Windows", () => {
    for (const userAgent of [LINUX_USER_AGENT, WINDOWS_USER_AGENT]) {
      vi.stubGlobal("navigator", { userAgent });
      const html = render();
      expect(html).not.toContain("macOS widgets &amp; controls");
      expect(html).not.toContain("Show in Dock");
      expect(html).not.toContain("Delete previous version");
      expect(html).not.toContain("Previous Mac version");
      expect(html).not.toContain("Only when the window is visible");
      expect(html).not.toContain("settings-native-surfaces");
      expect(html).not.toContain("macOS widgets and controls");
      expect(html).not.toContain("Widget and control profile");
      expect(html).not.toContain("Widget refresh interval");
      expect(html).not.toContain("samples traffic every second");
      expect(html).toContain("0 of 7 tips hidden on this page.");
      expect(html).not.toContain("macOS Shield");
    }
    expect(settingsSectionsForPlatform("linux").map((section) => section.id)).not.toContain(
      "settings-native-surfaces",
    );
    expect(settingsSectionsForPlatform("macos").map((section) => section.id)).toContain(
      "settings-native-surfaces",
    );
    expect(settingsSectionsForPlatform("linux").map((section) => section.id)).toContain(
      "settings-linux",
    );
    expect(settingsSectionsForPlatform("macos").map((section) => section.id)).not.toContain(
      "settings-linux",
    );
    expect(settingsSectionsForPlatform("windows").map((section) => section.id)).not.toContain(
      "settings-linux",
    );
    expect(backupSectionsForPlatform("linux")).not.toContain("native_surfaces");
    expect(backupSectionsForPlatform("windows")).not.toContain("native_surfaces");
    expect(backupSectionsForPlatform("macos")).toContain("native_surfaces");
    expect(BACKUP_SECTION_KEYS).toContain("native_surfaces");
    expect(BACKUP_SECTION_KEYS).toContain("shortcuts");
    expect(backupSectionsForPlatform("linux")).toContain("shortcuts");
  });

  it("lists optional discovery tips with individual reset actions when dismissed", () => {
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => key === "ordonnanz.desktop.dismissedTips"
          ? JSON.stringify(["profiles:import-profile"])
          : null,
        setItem: () => undefined,
      },
      dispatchEvent: () => true,
    });
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initial={response} initialSection="settings-tips" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Profiles");
    expect(html).toContain("Import a profile");
    expect(html).toContain("Hidden after choosing Don&#x27;t show again.");
    expect(html).toContain("Show tip again");
    expect(html).toContain("Reset all Profiles tips");
    expect(html).toContain("Optimizer");
    expect(html).toContain("View preferences");
    expect(html).toContain("Available in context.");
  });

  it("shows individual restore actions only for dismissed security tips", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initialSection="settings-tips" initial={{
            ...response,
            settings: { ...settings, security: { post_quantum_policy: "warn", dismissed_tips: [
              "connection.post_quantum_key_exchange",
              "outbounds.post_quantum_key_exchange",
              "future.tip",
            ] } },
          }} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Show this tip again · Connection");
    expect(html).toContain("Show this tip again · Outbound editor");
    expect(html).not.toContain("Show this tip again · Profile editor");
    expect(html).not.toContain("future.tip");
  });

  it("renders the dedicated shortcuts page with desktop and terminal bindings", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initial={response} initialSection="settings-shortcuts" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="true"[^>]*>Shortcuts<\/button>/);
    expect(html).toContain('id="settings-shortcuts"');
    expect(html).toContain("Enable keyboard shortcuts");
    expect(html).toContain("Show shortcut hints");
    expect(html).toContain("Enable Vim-style terminal keys");
    expect(html).toContain("Desktop app");
    expect(html).toContain("Terminal dashboard (ordonnanz tui)");
    expect(html).toContain("Vim-style keys");
    expect(html).toContain("Go to Connection");
    expect(html).toContain("Change shortcut for Show keyboard shortcuts");
    expect(html).toContain("Change shortcut for Vim: move down");
    expect(html).toContain(">F1</button>");
    expect(html).toContain(">⌘1</button>");
    expect(html).toContain(">⌘,</button>");
    expect(html).toContain(">⇧⌘C</button>");
    expect(html).toContain(">Q</button>");
    expect(html).toContain(">Space</button>");
    expect(html).toContain(">J</button>");
    expect(html).toContain(">K</button>");
    expect(html).toContain(">H</button>");
    expect(html).toContain(">L</button>");
    expect(html).toContain(">G</button>");
    expect(html).toContain(">⇧G</button>");
    expect(html).toContain("Defaults follow your operating system");
    expect(html).toContain("Search shortcuts");
    expect(html).toContain("Element shortcuts");
    expect(html).toContain('id="settings-shortcuts-page:connection"');
    expect(html).toContain('id="settings-shortcuts-page:profiles"');
    expect(html).toContain("Connect or disconnect");
    expect(html).toContain("Import and validate");
    expect(html).toContain("Reset all shortcuts to defaults");
    expect(html).toContain("Backspace or Delete to clear the shortcut");
    expect(html).toContain("Reset shortcut for Go to Connection");
  });

  it("shows Ctrl-based defaults on Linux and Windows", () => {
    vi.stubGlobal("navigator", { userAgent: LINUX_USER_AGENT });
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initial={response} initialSection="settings-shortcuts" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain(">Ctrl+1</button>");
    expect(html).toContain(">Ctrl+,</button>");
    expect(html).toContain(">Ctrl+Shift+C</button>");
    expect(html).not.toContain(">⌘1</button>");
  });

  it("shows duplicate shortcut conflicts and reports them in plain language", () => {
    const conflicting: SettingsResponse = {
      ...response,
      settings: {
        ...settings,
        shortcuts: {
          enabled: true,
          show_hints: true,
          vim_keys: true,
          bindings: {
            "desktop.help": "alt+1",
            "desktop.nav.connection": "alt+1",
          },
        },
      },
    };
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initial={conflicting} initialSection="settings-shortcuts" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Resolve duplicate shortcuts before saving");
    expect(html).toContain("⌥1 is used by Show keyboard shortcuts and Go to Connection");
    expect(html).toContain('role="alert"');
  });

  it("shows the Linux NetworkManager workaround only on Linux and keeps it off by default", () => {
    vi.stubGlobal("navigator", { userAgent: LINUX_USER_AGENT });
    const html = render();
    expect(html).toContain("Linux desktop");
    expect(html).toContain("NetworkManager connectivity indicator workaround");
    expect(html).toContain("Optional alternative for GNOME/KDE.");
    expect(html).toContain("Linux normally works without this");
    expect(html).toContain("No probe traffic is allowed outside the tunnel");
    expect(html).toMatch(/id="settings-linux"/);

    for (const userAgent of [MAC_USER_AGENT, WINDOWS_USER_AGENT]) {
      vi.stubGlobal("navigator", { userAgent });
      const other = render();
      expect(other).not.toContain("Linux desktop");
      expect(other).not.toContain("NetworkManager connectivity indicator workaround");
      expect(other).toContain("Kill switch");
      expect(other).not.toContain('id="settings-linux"');
    }
  });

  it.each([MAC_USER_AGENT, WINDOWS_USER_AGENT, LINUX_USER_AGENT])("shows connection protection directly on %s", (userAgent) => {
    vi.stubGlobal("navigator", { userAgent });
    const selected = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initial={response} initialSection="settings-connection-protection" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(selected).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="true"[^>]*>Connection protection<\/button>/);
    expect(selected).toContain('id="settings-connection-protection"');
    expect(selected).toContain("Kill switch");
  });

  it("lists only platform-appropriate page shortcuts in the Shortcuts directory", () => {
    const renderShortcutTab = () =>
      renderToStaticMarkup(
        <ThemeProvider>
          <I18nProvider>
            <SettingsScreen initial={response} initialSection="settings-shortcuts" />
          </I18nProvider>
        </ThemeProvider>,
      );
    vi.stubGlobal("navigator", { userAgent: LINUX_USER_AGENT });
    const linux = renderShortcutTab();
    expect(linux).toContain("Linux desktop tab");
    expect(linux).toContain("Linux desktop readiness");
    expect(linux).not.toContain("macOS widgets &amp; controls tab");
    expect(linux).not.toContain("Native macOS VPN profile");
    expect(linux).not.toContain("macOS setup");
    vi.stubGlobal("navigator", { userAgent: MAC_USER_AGENT });
    const macos = renderShortcutTab();
    expect(macos).toContain("macOS widgets &amp; controls tab");
    expect(macos).toContain("Native macOS VPN profile");
    expect(macos).toContain("macOS setup");
    expect(macos).not.toContain("Linux desktop tab");
    expect(macos).not.toContain("Linux desktop readiness");
  });

  it("falls back from the macOS-only settings section on Linux", () => {
    vi.stubGlobal("navigator", { userAgent: LINUX_USER_AGENT });
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SettingsScreen initial={response} initialSection="settings-native-surfaces" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toMatch(/<button[^>]*role="tab"[^>]*aria-selected="true"[^>]*>Appearance<\/button>/);
    expect(html).not.toContain("settings-native-surfaces");
  });

  it("shows the sidebar connection panel preference on by default and respects saved false", () => {
    const switchByLabel = (html: string, label: string) => {
      const labelMatch = html.match(new RegExp(`<label id="([^"]+)" class="ui-switch__label" for="[^"]+">${label}</label>`));
      expect(labelMatch).not.toBeNull();
      const labelId = labelMatch?.[1];
      return [...html.matchAll(/<button\b[^>]*role="switch"[^>]*>/g)]
        .map((match) => match[0])
        .find((tag) => tag.includes(`aria-labelledby="${labelId}"`)) ?? "";
    };
    const renderWithLayout = () => renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <DesktopLayoutProvider>
            <SettingsScreen initial={response} />
          </DesktopLayoutProvider>
        </I18nProvider>
      </ThemeProvider>,
    );
    const enabled = renderWithLayout();
    expect(enabled).toContain("Sidebar connection panel");
    expect(enabled).toContain("Show connection status, live session telemetry and a quick Connect or Disconnect action");
    expect(switchByLabel(enabled, "Sidebar connection panel")).toContain('aria-checked="true"');

    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => key === "ordonnanz.desktop.sidebarConnectionPanel" ? "false" : null,
        setItem: () => undefined,
      },
    });
    const disabled = renderWithLayout();
    expect(switchByLabel(disabled, "Sidebar connection panel")).toContain('aria-checked="false"');
  });
});
