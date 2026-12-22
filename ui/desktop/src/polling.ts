//! Visibility-aware polling helper.
//!
//! Background/hidden windows skip periodic daemon polling so the webview does not keep
//! re-rendering while the user is not looking at it; the next visible tick refreshes the
//! current view. Server-side (SSR) tests treat the document as visible.

export const shouldPoll = (): boolean =>
  typeof document === "undefined" || document.visibilityState !== "hidden";

/** Retry startup reads while the background core is attaching. Never replay actions. */
export async function readOnReopen<T>(read: () => Promise<T>, current: () => boolean): Promise<T> {
  const deadline = Date.now() + 5000;
  for (const delay of [200, 500, 1000, 2000]) {
    try {
      return await read();
    } catch (error) {
      if (!current() || Date.now() + delay > deadline) throw error;
      await new Promise((resolve) => setTimeout(resolve, delay));
      if (!current()) throw error;
    }
  }
  return read();
}
