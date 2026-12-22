/// Human-readable byte count with binary units.
export const formatBytes = (bytes: number): string => {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const exponent = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1,
  );
  const value = bytes / 1024 ** exponent;
  return exponent === 0 ? `${value} B` : `${value.toFixed(1)} ${units[exponent]}`;
};

/// Unix seconds as a sortable UTC timestamp.
export const formatUnixTime = (seconds: number): string => {
  if (!Number.isFinite(seconds)) {
    return "—";
  }
  return `${new Date(seconds * 1000).toISOString().replace("T", " ").slice(0, 19)} UTC`;
};

/// The public feed URL for one client.
export const subscriptionUrl = (
  baseUrl: string,
  subscriptionId: string,
  format?: "plain" | "base64" | "clash",
): string => {
  const base = `${baseUrl.replace(/\/+$/, "")}/sub/${encodeURIComponent(subscriptionId)}`;
  return format ? `${base}?format=${format}` : base;
};