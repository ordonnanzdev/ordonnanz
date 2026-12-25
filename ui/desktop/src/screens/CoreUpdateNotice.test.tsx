import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { CoreUpdateOutcome, CoreUpdateStatus } from "../bridge/client";
import { formatBytes } from "../i18n";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import {
  CoreUpdateNotice,
  CoreUpdateRecovery,
  coreUpdateButtonLabel,
  coreUpdateNotificationText,
  coreUpdateOutcomeFailed,
  coreUpdateOutcomeText,
  coreUpdateProgressText,
} from "./CoreUpdateNotice";

const stale: CoreUpdateStatus = {
  app_version: "0.2.0",
  bundled_version: "0.2.0",
  bundled_bytes: 4 * 1024 * 1024,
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
};

const render = (props: Parameters<typeof CoreUpdateNotice>[0]) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>
        <CoreUpdateNotice {...props} />
      </I18nProvider>
    </ThemeProvider>,
  );

describe("core update notice", () => {
  it("offers old and new version and size with a reconnect action while connected", () => {
    const html = render({ initial: stale, connected: true });
    expect(html).toContain("Update app core");
    expect(html).toContain("0.1.0");
    expect(html).toContain("0.2.0");
    expect(html).toContain(formatBytes(2048, "en"));
    expect(html).toContain(formatBytes(4 * 1024 * 1024, "en"));
    expect(html).toContain("stays up when live update is supported");
    expect(html).toContain("Update core and reconnect");
  });

  it("does not promise disconnect or reconnect while disconnected", () => {
    const html = render({ initial: stale, connected: false });
    expect(html).toContain("nothing is disconnected or reconnected");
    expect(html).toContain("Update core</span>");
    expect(html).not.toContain("Update core and reconnect");
  });

  it("offers a refresh when the installed core commands are stale", () => {
    const html = render({
      initial: {
        ...stale,
        running_core_stale: false,
        running_version: "0.2.0",
        running_bytes: 4 * 1024 * 1024,
        installed_core_present: true,
        installed_version: "0.1.0",
        installed_bytes: 2048,
        installed_core_stale: true,
      },
    });
    expect(html).toContain("installed core commands do not match");
    expect(html).toContain("Old installed core");
    expect(html).toContain("refreshes them");
  });

  it("explains when an external core blocks automatic replacement", () => {
    const html = render({
      initial: {
        ...stale,
        running_core_managed: false,
        can_apply: false,
        detail: "The running core is managed outside the app. Restart it with your service manager, then reopen Ordonnanz.",
      },
    });
    expect(html).toContain("managed outside the app");
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*><span>Update core/);
  });

  it("stays hidden when the core already matches", () => {
    const html = render({
      initial: { ...stale, running_core_stale: false, update_available: false },
    });
    expect(html).not.toContain('aria-label="Core update"');
    expect(html).not.toContain("Update app core");
  });

  it("describes apply progress and reconnect outcomes honestly", () => {
    expect(coreUpdateButtonLabel(true)).toBe("Update core and reconnect");
    expect(coreUpdateButtonLabel(false)).toBe("Update core");
    expect(coreUpdateProgressText(true)).toContain("keeping the connection up");
    expect(coreUpdateProgressText(false)).toContain("Stopping the old core");
    const current = { updated: true, live_updated: false, was_connected: false, reconnected: false, installed_core_updated: false, reconnect_error: null };
    expect(coreUpdateOutcomeText({ ...current, live_updated: true })).toContain("updated live without disconnecting");
    expect(coreUpdateOutcomeText(current)).toContain("remained off");
    expect(coreUpdateOutcomeText({ ...current, was_connected: true, reconnected: true })).toContain("restored");
    expect(
      coreUpdateOutcomeText({ ...current, was_connected: true, reconnect_error: "core busy" } as CoreUpdateOutcome),
    ).toContain("core busy");
    expect(coreUpdateOutcomeText({ ...current, updated: false })).toContain("already up to date");
    expect(coreUpdateOutcomeText({ ...current, installed_core_updated: true })).toContain("Installed core commands");
  });

  it("treats a live update as a success rather than a reconnect error", () => {
    const live = {
      updated: true,
      live_updated: true,
      was_connected: true,
      reconnected: false,
      installed_core_updated: true,
      reconnect_error: null,
    } satisfies CoreUpdateOutcome;
    expect(coreUpdateOutcomeFailed(live)).toBe(false);
    expect(coreUpdateNotificationText(live)).toBe("Core updated live without disconnecting.");
    expect(coreUpdateNotificationText(live)).not.toContain("reconnecting did not complete");

    const reconnectFailure = {
      ...live,
      live_updated: false,
      installed_core_updated: false,
    } satisfies CoreUpdateOutcome;
    expect(coreUpdateOutcomeFailed(reconnectFailure)).toBe(true);
    expect(coreUpdateNotificationText(reconnectFailure)).toBe(
      "Core updated, but reconnecting did not complete.",
    );
    expect(
      coreUpdateNotificationText({ ...reconnectFailure, reconnected: true }),
    ).toBe("Core updated and the previous connection was restored.");
    expect(
      coreUpdateNotificationText({ ...reconnectFailure, was_connected: false }),
    ).toBe("Core updated.");
    expect(
      coreUpdateNotificationText({ ...live, updated: false }),
    ).toBe("The core is already up to date.");
  });

  it("shows only the matching operating system's core update recovery steps", () => {
    const windows = renderToStaticMarkup(<CoreUpdateRecovery platform="windows" />);
    expect(windows).toContain("If the core update did not finish");
    expect(windows).toContain("%LOCALAPPDATA%");
    expect(windows).toContain("Windows Security");
    expect(windows).not.toContain("Applications");
    expect(windows).not.toContain("distribution package");
    expect(windows).not.toContain("~/.local/bin");

    const macos = renderToStaticMarkup(<CoreUpdateRecovery platform="macos" />);
    expect(macos).toContain("Move ordonnanz to Applications");
    expect(macos).toContain("~/.local/bin");
    expect(macos).not.toContain("Windows Security");
    expect(macos).not.toContain("distribution package");
    expect(macos).not.toContain("%LOCALAPPDATA%");

    const linux = renderToStaticMarkup(<CoreUpdateRecovery platform="linux" />);
    expect(linux).toContain("distribution package");
    expect(linux).toContain("ordonnanzd user service");
    expect(linux).toContain("~/.local/bin");
    expect(linux).not.toContain("Windows Security");
    expect(linux).not.toContain("Applications");
    expect(linux).not.toContain("%LOCALAPPDATA%");

    const other = renderToStaticMarkup(<CoreUpdateRecovery platform="other" />);
    expect(other).toContain("Quit and reopen ordonnanz");
    expect(other).not.toContain("%LOCALAPPDATA%");
    expect(other).not.toContain("distribution package");
  });

  it.each([
    ["windows", "%LOCALAPPDATA%", "distribution package"],
    ["macos", "Move ordonnanz to Applications", "%LOCALAPPDATA%"],
    ["linux", "distribution package", "Windows Security"],
  ] as const)(
    "shows platform-specific recovery guidance after a failed update on %s",
    (platform, marker, otherPlatformMarker) => {
      const html = render({
        initial: stale,
        connected: true,
        platform,
        initialOutcomeError: "The old core did not exit.",
      });
      expect(html).toContain("The old core did not exit.");
      expect(html).toContain(marker);
      expect(html).not.toContain(otherPlatformMarker);
    },
  );
});
