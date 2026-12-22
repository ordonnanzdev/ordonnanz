import {
  DEFAULT_THEME_PREFERENCES,
  resolveAppearance,
  type Accent,
  type Appearance,
  type Density,
  type FontFamilyKey,
  type MotionPreference,
  type ThemePack,
  type ThemePreferences,
} from "./theme";

export interface DaemonAppearanceSettings {
  theme_pack: string;
  appearance: string;
  accent: string;
  density: string;
  motion: string;
  transparency: boolean;
  font_size: number;
  font_family: string;
}

export interface ThemeRoot {
  dataset: Record<string, string | undefined>;
  style: { setProperty(name: string, value: string): void };
}

export const THEME_PACKS: Array<{
  id: ThemePack;
  label: string;
  description: string;
  appearance: "light" | "dark" | "system";
}> = [
  { id: "system", label: "System", description: "Follows the operating system light or dark theme", appearance: "system" },
  { id: "daylight", label: "Daylight", description: "Light default palette", appearance: "light" },
  { id: "midnight", label: "Midnight", description: "Dark navy and gold default", appearance: "dark" },
  { id: "frost", label: "Frost", description: "Light translucent skin with opaque fallback", appearance: "light" },
  { id: "high-contrast", label: "High contrast", description: "Maximum contrast dark palette", appearance: "dark" },
];

export const applyThemePackSelection = (
  settings: DaemonAppearanceSettings,
  packId: ThemePack,
): DaemonAppearanceSettings => {
  const pack = THEME_PACKS.find((candidate) => candidate.id === packId);
  if (!pack) {
    return settings;
  }
  return { ...settings, theme_pack: pack.id, appearance: pack.appearance };
};

export const ACCENTS: Array<{ id: Accent; label: string }> = [
  { id: "gold", label: "Gold" },
  { id: "blue", label: "Blue" },
  { id: "teal", label: "Teal" },
];

const oneOf = <T extends string>(value: string, allowed: readonly T[], fallback: T): T =>
  (allowed as readonly string[]).includes(value) ? (value as T) : fallback;

export const preferencesFromAppearance = (
  settings: Partial<DaemonAppearanceSettings>,
): ThemePreferences => ({
  pack: oneOf(
    settings.theme_pack ?? DEFAULT_THEME_PREFERENCES.pack,
    ["system", "daylight", "midnight", "frost", "high-contrast"] as const,
    DEFAULT_THEME_PREFERENCES.pack,
  ),
  appearance: oneOf(
    settings.appearance ?? DEFAULT_THEME_PREFERENCES.appearance,
    ["light", "dark", "system"] as const,
    DEFAULT_THEME_PREFERENCES.appearance,
  ),
  accent: oneOf(
    settings.accent ?? DEFAULT_THEME_PREFERENCES.accent,
    ["gold", "blue", "teal"] as const,
    DEFAULT_THEME_PREFERENCES.accent,
  ),
  density: oneOf(
    settings.density ?? DEFAULT_THEME_PREFERENCES.density,
    ["comfortable", "compact"] as const,
    DEFAULT_THEME_PREFERENCES.density,
  ),
  motion: oneOf(
    settings.motion ?? DEFAULT_THEME_PREFERENCES.motion,
    ["full", "reduced"] as const,
    DEFAULT_THEME_PREFERENCES.motion,
  ),
  transparency:
    typeof settings.transparency === "boolean"
      ? settings.transparency
      : DEFAULT_THEME_PREFERENCES.transparency,
  fontSize:
    typeof settings.font_size === "number" && Number.isFinite(settings.font_size)
      ? Math.max(10, Math.min(24, Math.round(settings.font_size)))
      : DEFAULT_THEME_PREFERENCES.fontSize,
  fontFamily: oneOf(
    settings.font_family ?? DEFAULT_THEME_PREFERENCES.fontFamily,
    ["system", "sans", "serif", "mono"] as const,
    DEFAULT_THEME_PREFERENCES.fontFamily,
  ),
});

export const appearanceFromPreferences = (
  preferences: ThemePreferences,
): DaemonAppearanceSettings => ({
  theme_pack: preferences.pack,
  appearance: preferences.appearance,
  accent: preferences.accent,
  density: preferences.density,
  motion: preferences.motion,
  transparency: preferences.transparency,
  font_size: preferences.fontSize,
  font_family: preferences.fontFamily,
});

export const themeRootAttributes = (
  preferences: ThemePreferences,
  resolved: "light" | "dark",
): Record<string, string> => ({
  themePack: preferences.pack,
  theme: resolved,
  appearance: preferences.appearance,
  accent: preferences.accent,
  density: preferences.density,
  motion: preferences.motion,
  transparency: String(preferences.transparency),
  fontFamily: preferences.fontFamily,
});

export const applyThemeToRoot = (
  root: ThemeRoot,
  preferences: ThemePreferences,
  resolved: "light" | "dark",
): void => {
  const attributes = themeRootAttributes(preferences, resolved);
  for (const [key, value] of Object.entries(attributes)) {
    root.dataset[key] = value;
  }
  root.style.setProperty("--ui-font-size", `${preferences.fontSize}px`);
  root.style.setProperty(
    "--font-current",
    preferences.fontFamily === "system"
      ? "var(--font-ui)"
      : preferences.fontFamily === "mono"
        ? "var(--font-mono)"
        : `var(--font-${preferences.fontFamily})`,
  );
  root.style.setProperty("--accent-current", `var(--accent-${preferences.accent})`);
  root.style.setProperty("--density-current", `var(--density-${preferences.density})`);
  root.style.setProperty(
    "--motion-current",
    preferences.motion === "reduced" ? "var(--motion-reduced)" : "var(--motion-base)",
  );
  root.style.setProperty(
    "--transparency-current",
    preferences.transparency ? "var(--transparency-frost)" : "var(--transparency-default)",
  );
};

/** Convert daemon appearance settings to resolved theme preferences. */
export const resolveDaemonTheme = (
  settings: Partial<DaemonAppearanceSettings>,
  systemPrefersDark = false,
): { preferences: ThemePreferences; resolved: "light" | "dark" } => {
  const preferences = preferencesFromAppearance(settings);
  const resolved = resolveAppearance(preferences, systemPrefersDark);
  return { preferences, resolved };
};

export type { Accent, Appearance, Density, FontFamilyKey, MotionPreference, ThemePack };
