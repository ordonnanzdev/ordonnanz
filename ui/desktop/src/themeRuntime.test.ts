import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { resolveDaemonTheme, applyThemeToRoot, appearanceFromPreferences, applyThemePackSelection, preferencesFromAppearance, themeRootAttributes } from "./themeRuntime";
import { DEFAULT_THEME_PREFERENCES } from "./theme";

describe("theme engine and appearance runtime", () => {
  it("maps daemon appearance settings both ways with safe fallbacks", () => {
    const preferences = preferencesFromAppearance({
      theme_pack: "frost",
      appearance: "system",
      accent: "blue",
      density: "compact",
      motion: "reduced",
      transparency: true,
      font_size: 16,
      font_family: "sans",
    });
    expect(preferences).toEqual({
      pack: "frost",
      appearance: "system",
      accent: "blue",
      density: "compact",
      motion: "reduced",
      transparency: true,
      fontSize: 16,
      fontFamily: "sans",
    });
    expect(appearanceFromPreferences(preferences).theme_pack).toBe("frost");
    const fallback = preferencesFromAppearance({
      theme_pack: "unknown",
      appearance: "neon",
      accent: "pink",
      font_size: 99,
      font_family: "comic",
    });
    expect(fallback.pack).toBe(DEFAULT_THEME_PREFERENCES.pack);
    expect(fallback.appearance).toBe("system");
    expect(fallback.accent).toBe("gold");
    expect(fallback.fontSize).toBe(24);
    expect(fallback.fontFamily).toBe("system");
  });

  it("resolves system appearance and exposes root attributes", () => {
    const dark = resolveDaemonTheme({ theme_pack: "daylight", appearance: "system" }, true);
    expect(dark.resolved).toBe("dark");
    const systemLight = resolveDaemonTheme({ theme_pack: "midnight", appearance: "system" }, false);
    expect(systemLight.resolved).toBe("light");
    const light = resolveDaemonTheme({ theme_pack: "midnight", appearance: "light" }, true);
    expect(light.resolved).toBe("light");
    const attributes = themeRootAttributes(dark.preferences, dark.resolved);
    expect(attributes.theme).toBe("dark");
    expect(attributes.density).toBe("comfortable");
    expect(attributes.motion).toBe("full");
  });

  it("selecting a theme pack applies its native appearance even when the OS is light", () => {
    const base = preferencesFromAppearance({
      theme_pack: "daylight",
      appearance: "system",
    });
    const selected = applyThemePackSelection(appearanceFromPreferences(base), "midnight");
    expect(selected.theme_pack).toBe("midnight");
    expect(selected.appearance).toBe("dark");
    expect(resolveDaemonTheme(selected, false).resolved).toBe("dark");

    const daylight = applyThemePackSelection(selected, "daylight");
    expect(daylight.theme_pack).toBe("daylight");
    expect(daylight.appearance).toBe("light");
    expect(resolveDaemonTheme(daylight, true).resolved).toBe("light");
    expect(applyThemePackSelection(selected, "frost").appearance).toBe("light");
    expect(applyThemePackSelection(selected, "high-contrast").appearance).toBe("dark");

    const system = applyThemePackSelection(selected, "system");
    expect(system.theme_pack).toBe("system");
    expect(system.appearance).toBe("system");
    expect(resolveDaemonTheme(system, false).resolved).toBe("light");
    expect(resolveDaemonTheme(system, true).resolved).toBe("dark");
    expect(preferencesFromAppearance(system).pack).toBe("system");
  });

  it("applies runtime tokens to a root target", () => {
    const dataset: Record<string, string | undefined> = {};
    const properties: Record<string, string> = {};
    applyThemeToRoot(
      {
        dataset,
        style: { setProperty: (name, value) => { properties[name] = value; } },
      },
      {
        ...DEFAULT_THEME_PREFERENCES,
        pack: "high-contrast",
        appearance: "dark",
        accent: "teal",
        density: "compact",
        motion: "reduced",
        transparency: true,
        fontSize: 15,
        fontFamily: "mono",
      },
      "dark",
    );
    expect(dataset.themePack).toBe("high-contrast");
    expect(dataset.theme).toBe("dark");
    expect(dataset.accent).toBe("teal");
    expect(properties["--ui-font-size"]).toBe("15px");
    expect(properties["--font-current"]).toBe("var(--font-mono)");
    expect(properties["--motion-current"]).toBe("var(--motion-reduced)");
    expect(properties["--transparency-current"]).toBe("var(--transparency-frost)");
  });

  it("keeps theme context setters stable so settings effects cannot loop", () => {
    const source = readFileSync(new URL("./theme.tsx", import.meta.url), "utf8");
    expect(source).toContain("const setPreferences = useCallback(");
    expect(source).toContain("const setPack = useCallback(");
    expect(source).toContain("const setAppearance = useCallback(");
    expect(source).toContain("[preferences, resolvedAppearance, setPack, setAppearance, setPreferences]");
  });
});
