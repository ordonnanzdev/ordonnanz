import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { App, statusHeaderChanged } from "./App";
import { I18nProvider } from "./i18n";
import { ThemeProvider } from "./theme";

describe("desktop shell", () => {
  it("renders the primary navigation and connection workspace inside providers", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <App />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Primary navigation");
    expect(html).toContain("Connection");
    expect(html).toContain("Profiles");
    expect(html).toContain('data-theme-pack="daylight"');
    expect(html).toContain('id="main-content"');
    expect(html).toContain('class="screen-view"');
    expect(html).toContain("Loading connection status");
  });

  it("only treats displayed header status changes as header updates", () => {
    const base = {
      state: "idle",
      profile: null,
      since: null,
      bytes_up: 0,
      bytes_down: 0,
      resolver: null,
      last_exit_reason: null,
      generation: 0,
    };
    expect(statusHeaderChanged(null, base)).toBe(true);
    expect(statusHeaderChanged(base, { ...base, bytes_up: 123, bytes_down: 456 })).toBe(false);
    expect(statusHeaderChanged(base, { ...base, state: "active" })).toBe(true);
    expect(statusHeaderChanged(base, { ...base, profile: "work" })).toBe(true);
    expect(statusHeaderChanged(base, { ...base, generation: 2 })).toBe(true);
  });
});
