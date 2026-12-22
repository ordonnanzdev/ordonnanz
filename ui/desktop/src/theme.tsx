import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";

export type ThemePack = "system" | "daylight" | "midnight" | "frost" | "high-contrast";
export type Appearance = "light" | "dark" | "system";
export type Accent = "gold" | "blue" | "teal";
export type Density = "comfortable" | "compact";
export type MotionPreference = "full" | "reduced";
export type FontFamilyKey = "system" | "sans" | "serif" | "mono";

export interface ThemePreferences {
  pack: ThemePack;
  appearance: Appearance;
  accent: Accent;
  density: Density;
  motion: MotionPreference;
  transparency: boolean;
  fontSize: number;
  fontFamily: FontFamilyKey;
}

export const DEFAULT_THEME_PREFERENCES: ThemePreferences = {
  pack: "daylight",
  appearance: "system",
  accent: "gold",
  density: "comfortable",
  motion: "full",
  transparency: false,
  fontSize: 14,
  fontFamily: "system",
};

export const resolveAppearance = (
  preferences: Pick<ThemePreferences, "pack" | "appearance">,
  systemPrefersDark = false,
): "light" | "dark" => {
  if (preferences.appearance === "light" || preferences.appearance === "dark") {
    return preferences.appearance;
  }
  return systemPrefersDark ? "dark" : "light";
};

export type ThemeCssVariables = CSSProperties & Record<string, string>;

export const themeCssVariables = (preferences: ThemePreferences): ThemeCssVariables =>
  ({
    "--accent-current": `var(--accent-${preferences.accent})`,
    "--density-current": `var(--density-${preferences.density})`,
    "--motion-current":
      preferences.motion === "reduced"
        ? "var(--motion-reduced)"
        : "var(--motion-base)",
    "--transparency-current": preferences.transparency
      ? "var(--transparency-frost)"
      : "var(--transparency-default)",
    "--ui-font-size": `${preferences.fontSize}px`,
    "--font-current":
      preferences.fontFamily === "system"
        ? "var(--font-ui)"
        : preferences.fontFamily === "mono"
          ? "var(--font-mono)"
          : `var(--font-${preferences.fontFamily})`,
  }) as ThemeCssVariables;

export interface ThemeContextValue {
  preferences: ThemePreferences;
  pack: ThemePack;
  appearance: Appearance;
  resolvedAppearance: "light" | "dark";
  setPack: (pack: ThemePack) => void;
  setAppearance: (appearance: Appearance) => void;
  setPreferences: (preferences: Partial<ThemePreferences>) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export interface ThemeProviderProps {
  children: ReactNode;
  initial?: Partial<ThemePreferences>;
  persistKey?: string;
}

const readStored = (key: string | undefined): Partial<ThemePreferences> | null => {
  if (!key || typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<ThemePreferences>;
    return typeof parsed === "object" && parsed ? parsed : null;
  } catch {
    return null;
  }
};

const systemPrefersDark = (): boolean =>
  typeof window !== "undefined" &&
  typeof window.matchMedia === "function" &&
  window.matchMedia("(prefers-color-scheme: dark)").matches;

export const ThemeProvider = ({ children, initial, persistKey }: ThemeProviderProps) => {
  const [preferences, setPreferencesState] = useState<ThemePreferences>(() => ({
    ...DEFAULT_THEME_PREFERENCES,
    ...readStored(persistKey),
    ...initial,
  }));
  const [prefersDark, setPrefersDark] = useState<boolean>(() => systemPrefersDark());

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = (event: MediaQueryListEvent) => setPrefersDark(event.matches);
    setPrefersDark(media.matches);
    media.addEventListener?.("change", listener);
    return () => media.removeEventListener?.("change", listener);
  }, []);

  const resolvedAppearance = resolveAppearance(preferences, prefersDark);

  useEffect(() => {
    if (typeof document !== "undefined") {
      const root = document.documentElement;
      root.dataset.themePack = preferences.pack;
      root.dataset.theme = resolvedAppearance;
      root.dataset.accent = preferences.accent;
      root.dataset.density = preferences.density;
      root.dataset.motion = preferences.motion;
      root.dataset.transparency = String(preferences.transparency);
      root.style.setProperty("--ui-font-size", `${preferences.fontSize}px`);
      root.style.setProperty(
        "--font-current",
        preferences.fontFamily === "system"
          ? "var(--font-ui)"
          : preferences.fontFamily === "mono"
            ? "var(--font-mono)"
            : `var(--font-${preferences.fontFamily})`,
      );
    }
    if (persistKey && typeof window !== "undefined") {
      try {
        window.localStorage.setItem(persistKey, JSON.stringify(preferences));
      } catch {
        // Persistence is best effort; the daemon settings API is the source of truth.
      }
    }
  }, [preferences, resolvedAppearance, persistKey]);

  const setPack = useCallback(
    (pack: ThemePack) => setPreferencesState((current) => ({ ...current, pack })),
    [],
  );
  const setAppearance = useCallback(
    (appearance: Appearance) =>
      setPreferencesState((current) => ({ ...current, appearance })),
    [],
  );
  const setPreferences = useCallback(
    (partial: Partial<ThemePreferences>) =>
      setPreferencesState((current) => ({ ...current, ...partial })),
    [],
  );
  const value = useMemo<ThemeContextValue>(
    () => ({
      preferences,
      pack: preferences.pack,
      appearance: preferences.appearance,
      resolvedAppearance,
      setPack,
      setAppearance,
      setPreferences,
    }),
    [preferences, resolvedAppearance, setPack, setAppearance, setPreferences],
  );

  return (
    <ThemeContext.Provider value={value}>
      <div
        className="theme-root"
        data-theme-pack={preferences.pack}
        data-theme={resolvedAppearance}
        data-appearance={preferences.appearance}
        data-accent={preferences.accent}
        data-density={preferences.density}
        data-motion={preferences.motion}
        data-transparency={String(preferences.transparency)}
        data-font-family={preferences.fontFamily}
        style={themeCssVariables(preferences)}
      >
        {children}
      </div>
    </ThemeContext.Provider>
  );
};

export const useTheme = (): ThemeContextValue => {
  const value = useContext(ThemeContext);
  if (!value) {
    throw new Error("useTheme must be used inside ThemeProvider");
  }
  return value;
};
