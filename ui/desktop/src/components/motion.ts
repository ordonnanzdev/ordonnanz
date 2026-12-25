//! Shared motion timing helpers for transient overlays.
//!
//! CSS owns the visual transitions; these bounded values only decide when a closing
//! surface can safely unmount and whether reduced-motion users skip the exit wait.

export const DIALOG_EXIT_MS = 275;
export const POPOVER_EXIT_MS = 240;

/** True when either the OS or the in-app motion preference asks for reduced motion. */
export const reducedMotionActive = (): boolean => {
  if (typeof window === "undefined" || typeof document === "undefined") return false;
  try {
    if (typeof window.matchMedia === "function"
      && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      return true;
    }
    if (document.documentElement.dataset.motion === "reduced") return true;
    return document.querySelector('.theme-root[data-motion="reduced"]') !== null;
  } catch {
    return false;
  }
};
