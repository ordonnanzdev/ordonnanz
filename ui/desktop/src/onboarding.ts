/**
 * Desktop-local guided onboarding state.
 *
 * Invariants: the state is stored only in this desktop webview's local storage; an absent,
 * unreadable or unknown value is treated as pending so onboarding opens once on first launch.
 * Skipping and finishing are explicit persisted outcomes that never block the rest of the app.
 */
export type OnboardingState = "pending" | "completed" | "skipped";

export const ONBOARDING_STORAGE_KEY = "ordonnanz.desktop.onboarding";

export interface OnboardingStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

const browserStorage = (): OnboardingStorage | null => {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
};

export const parseOnboardingState = (
  raw: string | null | undefined,
): OnboardingState => (raw === "completed" || raw === "skipped" ? raw : "pending");

export const readOnboardingState = (
  storage?: OnboardingStorage | null,
): OnboardingState => {
  const target = storage === undefined ? browserStorage() : storage;
  if (!target) return "pending";
  try {
    return parseOnboardingState(target.getItem(ONBOARDING_STORAGE_KEY));
  } catch {
    return "pending";
  }
};

export const writeOnboardingState = (
  state: OnboardingState,
  storage?: OnboardingStorage | null,
): void => {
  const target = storage === undefined ? browserStorage() : storage;
  if (!target) return;
  try {
    target.setItem(ONBOARDING_STORAGE_KEY, state);
  } catch {
    // Storage can be unavailable; the in-memory outcome still applies for this session.
  }
};
