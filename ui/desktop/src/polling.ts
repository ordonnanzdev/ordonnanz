//! Visibility-aware polling helper.
//!
//! Background/hidden windows skip periodic daemon polling so the webview does not keep
//! re-rendering while the user is not looking at it; the next visible tick refreshes the
//! current view. Server-side (SSR) tests treat the document as visible.

export const shouldPoll = (): boolean =>
  typeof document === "undefined" || document.visibilityState !== "hidden";
