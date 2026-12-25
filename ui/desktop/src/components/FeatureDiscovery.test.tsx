import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { DesktopLayoutProvider } from "../desktopLayout";
import { UiModeProvider } from "../uiMode";
import type { ProfileView, StatusResponse } from "../bridge/types";
import { resetSessionDismissedTips } from "../tips";
import { FeatureDiscovery } from "./FeatureDiscovery";
import { ConnectionScreen } from "../screens/ConnectionScreen";

afterEach(() => {
  resetSessionDismissedTips();
  vi.unstubAllGlobals();
});

const render = (node: ReactNode) => renderToStaticMarkup(
  <ThemeProvider>
    <I18nProvider>
      <DesktopLayoutProvider>
        <UiModeProvider initialMode="basic">{node}</UiModeProvider>
      </DesktopLayoutProvider>
    </I18nProvider>
  </ThemeProvider>,
);

const profiles: ProfileView[] = [
  { name: "work", path: "work.ordn", group: "local", active: false, valid: true, outbound: "proxy" },
];

const errorStatus: StatusResponse = {
  state: "error",
  profile: "work",
  since: null,
  bytes_up: 0,
  bytes_down: 0,
  resolver: null,
  last_exit_reason: "not connected; failing invariants: [LI-11]; torn down",
  last_profile: "work",
  generation: 1,
};

describe("contextual feature discovery tips", () => {
  it("shows one lightweight optional tip for the current page with plain dismiss options", () => {
    const profilesTip = render(
      <FeatureDiscovery
        screen="profiles"
        onNavigate={() => undefined}
        onOpenProfilesImport={() => undefined}
      />,
    );
    expect(profilesTip).toContain('aria-label="Feature discovery tip"');
    expect(profilesTip).toContain("Import a profile");
    expect(profilesTip).toContain("Import profile");
    expect(profilesTip).toContain("Learn more");
    expect(profilesTip).toContain("Not now");
    expect(profilesTip).toContain("Don&#x27;t show again");
    expect(profilesTip.match(/discovery-tip"/g)).toHaveLength(1);

    const connectionsTip = render(
      <FeatureDiscovery screen="connections" onNavigate={() => undefined} />,
    );
    expect(connectionsTip).toContain("Network Testing");
    expect(connectionsTip).toContain("Open Network Testing");

    const gamingTip = render(
      <FeatureDiscovery screen="gaming" onNavigate={() => undefined} />,
    );
    expect(gamingTip).toContain("Optimizer");
    expect(gamingTip).toContain("Prioritize supported games and apps without changing your profile.");

    const settingsTip = render(
      <FeatureDiscovery screen="settings" onNavigate={() => undefined} />,
    );
    expect(settingsTip).toContain("View preferences");
    expect(settingsTip).toContain("Open Appearance");
  });

  it("offers reopening hidden Session details and respects the support connection state", () => {
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => key === "ordonnanz.desktop.connectionDetails" ? "closed" : null,
        setItem: () => undefined,
      },
      dispatchEvent: () => true,
    });
    const tip = render(
      <FeatureDiscovery screen="connection" connectionReady onNavigate={() => undefined} />,
    );
    expect(tip).toContain("Session details");
    expect(tip).toContain("Open Session details");
    const hiddenDuringProblem = render(
      <FeatureDiscovery screen="connection" connectionReady={false} onNavigate={() => undefined} />,
    );
    expect(hiddenDuringProblem).not.toContain("Feature discovery tip");
    expect(hiddenDuringProblem).not.toContain("Session details");
  });

  it("hides a dismissed optional tip without hiding essential connection warnings", () => {
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => key === "ordonnanz.desktop.dismissedTips"
          ? JSON.stringify(["connection:session-details"])
          : null,
        setItem: () => undefined,
      },
      dispatchEvent: () => true,
    });
    const html = render(
      <>
        <FeatureDiscovery screen="connection" connectionReady onNavigate={() => undefined} />
        <ConnectionScreen initialStatus={errorStatus} initialProfiles={profiles} />
      </>,
    );
    expect(html).not.toContain("Feature discovery tip");
    expect(html).toContain("Connection needs attention");
    expect(html).toContain("not connected; failing invariants: [LI-11]; torn down");
    expect(html).toContain("Emergency recovery");
  });
});
