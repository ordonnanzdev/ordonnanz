import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi, afterEach } from "vitest";
import { I18nProvider } from "./i18n";
import { ThemeProvider } from "./theme";
import {
  ONBOARDING_STORAGE_KEY,
  parseOnboardingState,
  readOnboardingState,
  writeOnboardingState,
  type OnboardingStorage,
} from "./onboarding";
import { applySetupMode, OnboardingWizard, ONBOARDING_STEPS } from "./screens/OnboardingWizard";
import { SettingsScreen } from "./screens/SettingsScreen";
import { PermissionsScreen } from "./screens/PermissionsScreen";
import { DesktopLayoutProvider } from "./desktopLayout";
import { UiModeProvider } from "./uiMode";
import { baseSettingsResponse } from "./testFixtures";
import type { ProfileView } from "./bridge/types";
import { settingsApi, type SettingsResponse } from "./daemonApi";

const memoryStorage = (initial?: string): OnboardingStorage & { data: Map<string, string> } => {
  const data = new Map<string, string>();
  if (initial !== undefined) data.set(ONBOARDING_STORAGE_KEY, initial);
  return {
    data,
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value);
    },
  };
};

const render = (node: ReactNode) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>{node}</I18nProvider>
    </ThemeProvider>,
  );

const windowsSettings: SettingsResponse = {
  ...baseSettingsResponse,
  settings: {
    ...baseSettingsResponse.settings,
    connection: { ...baseSettingsResponse.settings.connection, mode: "tun" },
  },
  capabilities: [
    {
      key: "connection.windows_helper",
      supported: true,
      detail: "Windows helper service is installed and running; standard TUN uses the helper-owned Wintun adapter.",
    },
    {
      key: "connection.tun",
      supported: true,
      detail: "Windows TUN is ready for standard tun and tun+local-proxy modes.",
    },
    {
      key: "connection.system_proxy",
      supported: false,
      detail: "system-proxy OS integration is available on macOS and Linux GNOME/KDE; other platforms remain unimplemented",
    },
  ],
};

const validProfile: ProfileView = {
  name: "work",
  path: "work.ordn",
  group: "local",
  active: false,
  valid: true,
  outbound: "proxy",
};

describe("desktop onboarding state", () => {
  it("defaults to pending and persists explicit completed or skipped outcomes", () => {
    expect(parseOnboardingState(null)).toBe("pending");
    expect(parseOnboardingState("unknown")).toBe("pending");
    expect(parseOnboardingState("completed")).toBe("completed");
    expect(parseOnboardingState("skipped")).toBe("skipped");
    const storage = memoryStorage();
    expect(readOnboardingState(storage)).toBe("pending");
    writeOnboardingState("skipped", storage);
    expect(readOnboardingState(storage)).toBe("skipped");
    writeOnboardingState("completed", storage);
    expect(readOnboardingState(storage)).toBe("completed");
    expect(storage.data.get(ONBOARDING_STORAGE_KEY)).toBe("completed");
  });

  it("keeps existing layout, interface mode, theme and unrelated settings when onboarding is skipped", () => {
    const storage = memoryStorage();
    storage.setItem("ordonnanz.desktop.layout", "detailed");
    storage.setItem("ordonnanz.desktop.uiMode", "advanced");
    storage.setItem("ordonnanz.desktop.theme", JSON.stringify({ appearance: "dark" }));
    storage.setItem("ordonnanz.desktop.dismissedTips", JSON.stringify(["profiles:import-profile"]));
    writeOnboardingState("skipped", storage);
    expect(storage.getItem(ONBOARDING_STORAGE_KEY)).toBe("skipped");
    expect(storage.getItem("ordonnanz.desktop.layout")).toBe("detailed");
    expect(storage.getItem("ordonnanz.desktop.uiMode")).toBe("advanced");
    expect(storage.getItem("ordonnanz.desktop.theme")).toBe(JSON.stringify({ appearance: "dark" }));
    expect(storage.getItem("ordonnanz.desktop.dismissedTips")).toBe(JSON.stringify(["profiles:import-profile"]));
  });
});

describe("guided onboarding wizard", () => {
  it("renders the welcome step with plain-language scope and a skip path", () => {
    const html = render(
      <OnboardingWizard
        open
        initialStep={0}
        initialSettings={windowsSettings}
        platform="windows"
        onClose={() => undefined}
      />,
    );
    expect(html).toContain("Set up ordonnanz");
    expect(html).toContain("Welcome to ordonnanz");
    expect(html).toContain("Skip onboarding");
    expect(html).toContain("Settings → Onboarding");
    expect(html).toContain("Step 1 of 4: Welcome");
    expect(html).toContain('aria-label="Onboarding progress"');
    expect(html).toContain('aria-current="step"');
    expect(html).not.toContain("Save mode and continue");
    expect(html).toContain("Display preferences");
    expect(html).toContain("Recommended for a new installation");
    expect(html).toMatch(/<input[^>]*name="onboarding-ui-mode"[^>]*checked=""[^>]*value="basic"/);
    expect(html).toMatch(/<input[^>]*name="onboarding-desktop-layout"[^>]*checked=""[^>]*value="compact"/);
    expect(html).toContain("Theme follows your system appearance by default.");
    expect(html).toContain("<span>Continue</span></button>");
  });

  it("retains returning stored layout and interface mode instead of resetting to recommendations", () => {
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => {
          if (key === "ordonnanz.desktop.layout") return "detailed";
          if (key === "ordonnanz.desktop.uiMode") return "advanced";
          return null;
        },
        setItem: () => undefined,
      },
    });
    const html = render(
      <UiModeProvider>
        <DesktopLayoutProvider>
          <OnboardingWizard
            open
            initialStep={0}
            initialSettings={windowsSettings}
            platform="windows"
            onClose={() => undefined}
          />
        </DesktopLayoutProvider>
      </UiModeProvider>,
    );
    expect(html).toMatch(/<input[^>]*name="onboarding-ui-mode"[^>]*checked=""[^>]*value="advanced"/);
    expect(html).toMatch(/<input[^>]*name="onboarding-desktop-layout"[^>]*checked=""[^>]*value="detailed"/);
    expect(html).not.toMatch(/<input[^>]*name="onboarding-ui-mode"[^>]*checked=""[^>]*value="basic"/);
    expect(html).not.toMatch(/<input[^>]*name="onboarding-desktop-layout"[^>]*checked=""[^>]*value="compact"/);
  });

  it("shows live readiness for this platform, including the Windows helper, and hides other OS panels", () => {
    const html = render(
      <OnboardingWizard
        open
        initialStep={1}
        initialSettings={windowsSettings}
        platform="windows"
        onClose={() => undefined}
      />,
    );
    expect(html).toContain("Step 2 of 4: Check this computer");
    expect(html).toContain("Windows helper service");
    expect(html).toContain("TUN / full-device VPN");
    expect(html).toContain("System proxy");
    expect(html).toContain("helper-owned Wintun adapter");
    expect(html).toContain("supported");
    expect(html).toContain("unavailable");
    expect(html).toContain("Open System → Permissions");
    expect(html).not.toContain("Linux helper and authorization");
    expect(html).not.toContain("Native macOS VPN profile");
    expect(html).not.toContain("GNOME or KDE proxy settings");

    const mac = render(
      <OnboardingWizard
        open
        initialStep={1}
        initialSettings={windowsSettings}
        platform="macos"
        onClose={() => undefined}
      />,
    );
    expect(mac).toContain("Native macOS VPN profile");
    expect(mac).not.toContain("Windows helper service");

    const linux = render(
      <OnboardingWizard
        open
        initialStep={1}
        initialSettings={windowsSettings}
        platform="linux"
        onClose={() => undefined}
      />,
    );
    expect(linux).toContain("Linux helper and authorization");
    expect(linux).toContain("Tunneled DNS");
    expect(linux).not.toContain("Windows helper service");
    expect(linux).not.toContain("Native macOS VPN profile");
  });

  it("offers mode choices, disables unsupported modes with exact reasons and selects a supported fallback", () => {
    const html = render(
      <OnboardingWizard
        open
        initialStep={2}
        initialSettings={windowsSettings}
        platform="windows"
        onClose={() => undefined}
      />,
    );
    expect(html).toContain("Step 3 of 4: Connection mode");
    expect(html).toContain("Save mode and continue");
    expect(html).toMatch(/<input[^>]*checked=""[^>]*value="tun"/);
    expect(html).toContain("Local proxy only");
    expect(html).toContain("System proxy is unavailable in this daemon session");
    expect(html).not.toContain("Native macOS VPN profile (TUN)");

    const fallback = render(
      <OnboardingWizard
        open
        initialStep={2}
        initialSettings={{
          ...windowsSettings,
          capabilities: windowsSettings.capabilities.map((capability) =>
            capability.key === "connection.tun"
              ? { ...capability, supported: false }
              : capability,
          ),
        }}
        platform="windows"
        onClose={() => undefined}
      />,
    );
    expect(fallback).toMatch(/<input[^>]*checked=""[^>]*value="local-proxy"/);
    expect(fallback).toMatch(/<input[^>]*disabled=""[^>]*value="tun"/);
  });

  it("summarizes readiness, profiles and next steps on the final step", () => {
    const html = render(
      <OnboardingWizard
        open
        initialStep={3}
        initialSettings={windowsSettings}
        initialProfiles={[validProfile]}
        platform="windows"
        onClose={() => undefined}
        onNavigate={() => undefined}
      />,
    );
    expect(html).toContain("Step 4 of 4: Ready to connect");
    expect(html).toContain("TUN only is saved");
    expect(html).toContain("1 valid profile is ready");
    expect(html).toContain("Finish and open Profiles");
    expect(html).toContain("Finish and open Connection");
    expect(html).toContain("Finish and open Permissions");
    expect(html).toContain("press Connect");
    expect(html).toContain("You can run this setup again at any time from Settings → Onboarding.");
  });

  it("shows a clear profile import path when onboarding finishes without profiles", () => {
    const empty = render(
      <OnboardingWizard
        open
        initialStep={3}
        initialSettings={windowsSettings}
        initialProfiles={[]}
        platform="windows"
        onClose={() => undefined}
        onOpenProfileImport={() => undefined}
      />,
    );
    expect(empty).toContain("No valid profile yet");
    expect(empty).toContain("Import a profile to connect");
    expect(empty).toContain("<span>Import a profile</span></button>");
    expect(ONBOARDING_STEPS).toHaveLength(4);
  });

  it("offers the connection mode shortcut without nudging a change to the saved mode", () => {
    const same = render(
      <OnboardingWizard
        open
        initialStep={0}
        initialSettings={windowsSettings}
        platform="windows"
        onClose={() => undefined}
      />,
    );
    expect(same).toContain("<span>Keep TUN only</span></button>");
    expect(same).not.toContain("<span>Use TUN only</span></button>");
    expect(same).toContain("Your saved mode stays unchanged unless you explicitly choose to change it");
  });

  it("keeps live checks in a loading state until the service answers", () => {
    const html = render(
      <OnboardingWizard
        open
        initialStep={2}
        platform="windows"
        onClose={() => undefined}
      />,
    );
    expect(html).toContain("Loading connection modes");
  });
});

describe("onboarding entry points in settings and permissions", () => {
  it("offers rerun and skip controls from the Settings Onboarding tab with state-specific copy", () => {
    const skipped = render(
      <SettingsScreen
        initial={baseSettingsResponse}
        initialSection="settings-onboarding"
        onboardingState="skipped"
      />,
    );
    expect(skipped).toContain(">Onboarding</button>");
    expect(skipped).toContain("Guided onboarding");
    expect(skipped).toContain("Onboarding skipped");
    expect(skipped).toContain("It will not open automatically when the app starts");
    expect(skipped).toContain("Run onboarding again");
    expect(skipped).toContain("Skip onboarding");

    const pending = render(
      <SettingsScreen
        initial={baseSettingsResponse}
        initialSection="settings-onboarding"
        onboardingState="pending"
      />,
    );
    expect(pending).toContain("Onboarding is ready to run");
    expect(pending).toContain("Start onboarding now");
    expect(pending).toContain("It opens automatically when the app starts");

    const completed = render(
      <SettingsScreen
        initial={baseSettingsResponse}
        initialSection="settings-onboarding"
        onboardingState="completed"
      />,
    );
    expect(completed).toContain("Onboarding completed");
    expect(completed).toContain("You finished the step-by-step setup");
  });

  it("offers a guided onboarding action on the Permissions page when wired", () => {
    const html = render(
      <PermissionsScreen
        initialCapabilities={windowsSettings.capabilities}
        initialProxy={null}
        onStartOnboarding={() => undefined}
      />,
    );
    expect(html).toContain("Start guided onboarding");
    const without = render(
      <PermissionsScreen
        initialCapabilities={windowsSettings.capabilities}
        initialProxy={null}
      />,
    );
    expect(without).not.toContain("Start guided onboarding");
  });
});

describe("quick setup", () => {
  afterEach(() => vi.restoreAllMocks());

  it("only offers a confirmed mode and explains proxy coverage", () => {
    const html = render(<OnboardingWizard open platform="linux"
      initialSettings={{ ...windowsSettings, capabilities: [] }} onClose={() => undefined} />);
    expect(html).toContain("Use Local proxy only");
    expect(html).toContain("Only apps using the proxy");
    expect(html).not.toContain("Use TUN");
    expect(html).not.toContain("Windows");
    expect(html).not.toContain("macOS");
    expect(render(<OnboardingWizard open onClose={() => undefined} />)).not.toContain("Use TUN");
  });

  it("does not rewrite saved choices or apply a stale recommendation", async () => {
    const read = vi.spyOn(settingsApi, "get").mockResolvedValueOnce(windowsSettings)
      .mockResolvedValueOnce({ ...windowsSettings, capabilities: [] });
    const write = vi.spyOn(settingsApi, "update").mockResolvedValue(windowsSettings);
    await applySetupMode(windowsSettings, "tun", "windows");
    await expect(applySetupMode(windowsSettings, "tun", "windows")).rejects.toThrow("Refresh");
    expect(write).not.toHaveBeenCalled();
    const latest = structuredClone(windowsSettings);
    read.mockResolvedValue(latest);
    await applySetupMode(windowsSettings, "local-proxy", "windows");
    expect(write).toHaveBeenCalledWith({ ...latest.settings,
      connection: { ...latest.settings.connection, mode: "local-proxy" } });
  });
});
