import { version } from "../package.json";

export const desktopVersion = version;

/** The content hash of the webview entry point actually loaded by this window. */
export function desktopBuild(): string | null {
  if (typeof document === "undefined") return null;
  const entry = document.querySelector<HTMLScriptElement>('script[type="module"][src*="/assets/index-"]');
  return entry?.getAttribute("src")?.match(/\/assets\/index-([\w-]+)\.js$/)?.[1] ?? null;
}
