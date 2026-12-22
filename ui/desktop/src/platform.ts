/** Host operating system used to gate platform-specific desktop UI. */
export type DesktopPlatform = "macos" | "linux" | "windows" | "other";

/** Classify a browser/webview user agent into the desktop host platform. */
export const detectPlatform = (userAgent: string | null | undefined): DesktopPlatform => {
  const ua = (userAgent ?? "").toLowerCase();
  if (ua.includes("macintosh") || ua.includes("mac os x") || ua.startsWith("mac")) {
    return "macos";
  }
  if (ua.includes("windows") || ua.includes("win32") || ua.includes("win64")) {
    return "windows";
  }
  if (ua.includes("linux") || ua.includes("x11")) {
    return "linux";
  }
  return "other";
};

/** Platform of the running webview; non-browser renderers report `"other"`. */
export const currentPlatform = (): DesktopPlatform =>
  typeof navigator === "undefined" ? "other" : detectPlatform(navigator.userAgent);
