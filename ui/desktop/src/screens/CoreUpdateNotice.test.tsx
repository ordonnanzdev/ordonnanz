import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { CoreUpdateOutcome, CoreUpdateStatus } from "../bridge/client";
import { formatBytes } from "../i18n";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import {
  CoreUpdateNotice,
  coreUpdateButtonLabel,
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
    expect(html).toContain("disconnected first and reconnected");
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
    expect(coreUpdateProgressText(true)).toContain("Disconnecting safely");
    expect(coreUpdateProgressText(false)).toContain("Stopping the old core");
    const current = { updated: true, was_connected: false, reconnected: false, installed_core_updated: false, reconnect_error: null };
    expect(coreUpdateOutcomeText(current)).toContain("remained off");
    expect(coreUpdateOutcomeText({ ...current, was_connected: true, reconnected: true })).toContain("restored");
    expect(
      coreUpdateOutcomeText({ ...current, was_connected: true, reconnect_error: "core busy" } as CoreUpdateOutcome),
    ).toContain("core busy");
    expect(coreUpdateOutcomeText({ ...current, updated: false })).toContain("already up to date");
    expect(coreUpdateOutcomeText({ ...current, installed_core_updated: true })).toContain("Installed core commands");
  });
});
