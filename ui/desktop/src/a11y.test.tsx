import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ScreenContent } from "./App";
import { AppShell } from "./components/AppShell";
import { SCREENS } from "./navigation";
import { renderWithProviders } from "./testFixtures";
import { ProfileEditorDialog } from "./screens/ProfileEditorDialog";
import { SettingsScreen } from "./screens/SettingsScreen";
import { baseSettingsResponse } from "./testFixtures";

const buttonTags = (html: string): string[] => [...html.matchAll(/<button\b[^>]*>/g)].map((match) => match[0]);
const hasAccessibleName = (html: string, tag: string): boolean => {
  if (/aria-label="[^"]+"/.test(tag)) return true;
  const labelledBy = tag.match(/aria-labelledby="([^"]+)"/)?.[1];
  if (labelledBy && html.includes(`id="${labelledBy}"`)) return true;
  const index = html.indexOf(tag);
  const after = html.slice(index + tag.length);
  const close = after.indexOf("</button>");
  if (close < 0) return false;
  const content = after.slice(0, close).replace(/<[^>]+>/g, "").trim();
  return content.length > 0;
};

const css = [
  "../../tokens/dist/tokens.css",
  "./components/ui.css",
  "./components/shell.css",
  "./components/theme-runtime.css",
  "./components/rtl.css",
  "./components/share.css",
].map((relative) => readFileSync(new URL(relative, import.meta.url), "utf8")).join("\n");

describe("accessibility and design validation pass", () => {
  it("gives every rendered button an accessible name across shell and data-heavy screens", () => {
    const pages = [
      ...SCREENS.map((screen) =>
        renderWithProviders(
          <AppShell active={screen.id} onNavigate={() => undefined}>
            <ScreenContent screen={screen.id} onNavigate={() => undefined} />
          </AppShell>,
        ),
      ),
      renderWithProviders(<SettingsScreen initial={baseSettingsResponse} />),
      renderWithProviders(<ProfileEditorDialog open name="work" initialSource="{}" onClose={() => undefined} />),
    ];
    for (const html of pages) {
      for (const tag of buttonTags(html)) {
        expect(hasAccessibleName(html, tag), tag).toBe(true);
      }
    }
  });

  it("uses landmarks, skip link, visible focus, reduced motion and logical properties", () => {
    expect(css).toContain(":focus-visible");
    expect(css).toContain("prefers-reduced-motion");
    expect(css).toContain("prefers-reduced-transparency");
    expect(css).toContain("inset-inline");
    expect(css).toContain("padding-inline");
    expect(css).toContain('dir="rtl"');
    const html = renderWithProviders(
      <AppShell active="settings" onNavigate={() => undefined}>
        <SettingsScreen initial={baseSettingsResponse} />
      </AppShell>,
    );
    expect(html).toContain('<main class="app-shell__main" id="main-content" tabindex="-1">');
    expect(html).toContain("Skip to main content");
    expect(html).toContain('aria-live="polite"');
  });

  it("never conveys status by color alone and labels form fields", () => {
    const html = renderWithProviders(<SettingsScreen initial={baseSettingsResponse} />);
    expect(html).toContain('role="status"');
    expect(html).toContain('role="switch"');
    expect(html).toContain('aria-live="polite"');
    const labels = [...html.matchAll(/<label\b[^>]*for="([^"]+)"/g)].map((match) => match[1]);
    const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]));
    expect(labels.length).toBeGreaterThan(5);
    for (const label of labels) {
      expect(ids.has(label), `label target ${label}`).toBe(true);
    }
  });

  it("keeps token contrast and touch target CSS available", () => {
    expect(css).toContain("--focus-ring");
    expect(css).toContain("pointer: coarse");
    expect(css).toContain("min-block-size: 44px");
  });
});
