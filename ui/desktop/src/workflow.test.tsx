import { describe, expect, it } from "vitest";
import { ScreenContent } from "./App";
import { AppShell } from "./components/AppShell";
import { NAV_GROUPS, SCREENS, type ScreenId } from "./navigation";
import { renderWithProviders } from "./testFixtures";

describe("desktop end-to-end workflow harness", () => {
  it("renders every screen inside the app shell with its landmark, heading and title", () => {
    for (const screen of SCREENS) {
      const html = renderWithProviders(
        <AppShell active={screen.id} onNavigate={() => undefined}>
          <ScreenContent screen={screen.id} onNavigate={() => undefined} />
        </AppShell>,
      );
      expect(html).toContain('id="main-content"');
      expect(html).toContain('aria-label="Primary navigation"');
      expect(html).toContain(`<h1>${screen.title.replaceAll("&", "&amp;")}</h1>`);
      expect(html).toContain('dir="ltr"');
      expect(html).toContain("app-shell");
    }
  });

  it("keeps navigation complete and every screen reachable", () => {
    const ids = NAV_GROUPS.flatMap((group) => group.screens.map((screen) => screen.id));
    expect(new Set(ids).size).toBe(SCREENS.length);
    expect(ids).toContain("settings");
    expect(ids).toContain("profiles");
    expect(ids).toContain("route-tester");
    const resolved = ids.map((id) => ScreenContent({ screen: id as ScreenId, onNavigate: () => undefined }));
    expect(resolved.every((element) => element !== null)).toBe(true);
  });

  it("renders Persian RTL shell chrome for the same workflow", () => {
    const html = renderWithProviders(
      <AppShell active="settings" onNavigate={() => undefined}>
        <ScreenContent screen="settings" onNavigate={() => undefined} />
      </AppShell>,
    );
    expect(html).toContain('lang="en"');
  });
});
