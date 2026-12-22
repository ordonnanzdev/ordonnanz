import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

export type UiMode = "basic" | "advanced";

export const UI_MODE_STORAGE_KEY = "ordonnanz.desktop.uiMode";

export interface UiModeStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export const parseUiMode = (value: string | null | undefined): UiMode =>
  value === "advanced" ? "advanced" : "basic";

export const readUiMode = (storage?: UiModeStorage | null): UiMode => {
  let target = storage;
  if (target === undefined) {
    if (typeof window === "undefined") return "basic";
    try {
      target = window.localStorage;
    } catch {
      return "basic";
    }
  }
  if (!target) return "basic";
  try {
    return parseUiMode(target.getItem(UI_MODE_STORAGE_KEY));
  } catch {
    return "basic";
  }
};

export const writeUiMode = (mode: UiMode, storage?: UiModeStorage | null): void => {
  let target = storage;
  if (target === undefined) {
    if (typeof window === "undefined") return;
    try {
      target = window.localStorage;
    } catch {
      return;
    }
  }
  if (!target) return;
  try {
    target.setItem(UI_MODE_STORAGE_KEY, mode);
  } catch {
    // Storage can be unavailable; the in-memory mode still applies for this session.
  }
};

export interface UiModeContextValue {
  mode: UiMode;
  setMode: (mode: UiMode) => void;
  isBasic: boolean;
  isAdvanced: boolean;
}

const UiModeContext = createContext<UiModeContextValue | null>(null);

export const UiModeProvider = ({
  children,
  initialMode,
}: {
  children: ReactNode;
  initialMode?: UiMode;
}) => {
  const [mode, setModeState] = useState<UiMode>(() => initialMode ?? readUiMode());

  useEffect(() => {
    writeUiMode(mode);
    if (typeof document !== "undefined") {
      document.documentElement.dataset.uiMode = mode;
    }
  }, [mode]);

  const value: UiModeContextValue = {
    mode,
    setMode: setModeState,
    isBasic: mode === "basic",
    isAdvanced: mode === "advanced",
  };
  return <UiModeContext.Provider value={value}>{children}</UiModeContext.Provider>;
};

const fallbackMode: UiModeContextValue = {
  mode: "basic",
  setMode: () => {},
  isBasic: true,
  isAdvanced: false,
};

export const useUiMode = (): UiModeContextValue => useContext(UiModeContext) ?? fallbackMode;
