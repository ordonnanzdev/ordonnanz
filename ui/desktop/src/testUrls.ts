// Shared connectivity-test URL presets offered in test URL fields.

export interface TestUrlPreset {
  id: string;
  label: string;
  url: string;
}

export const TEST_URL_CUSTOM = "custom";

export const TEST_URL_PRESETS: TestUrlPreset[] = [
  { id: "cloudflare-http", label: "Cloudflare 204 (HTTP)", url: "http://cp.cloudflare.com/" },
  { id: "cloudflare-https", label: "Cloudflare 204 (HTTPS)", url: "https://cp.cloudflare.com/generate_204" },
  { id: "gstatic-https", label: "Google 204 (HTTPS)", url: "https://www.gstatic.com/generate_204" },
  { id: "gstatic-http", label: "Google 204 (HTTP)", url: "http://www.gstatic.com/generate_204" },
  { id: "android-https", label: "Android connectivity 204 (HTTPS)", url: "https://connectivitycheck.gstatic.com/generate_204" },
  { id: "android-http", label: "Android connectivity 204 (HTTP)", url: "http://connectivitycheck.android.com/generate_204" },
  { id: "apple-captive", label: "Apple captive check (HTTPS)", url: "https://captive.apple.com/hotspot-detect.html" },
  { id: "gnome-check", label: "GNOME network check (HTTP)", url: "http://nmcheck.gnome.org/check_network_status.txt" },
];

export const testUrlPresetId = (url: string): string =>
  TEST_URL_PRESETS.find((preset) => preset.url === url.trim())?.id ?? TEST_URL_CUSTOM;

export const testUrlPresetById = (id: string): TestUrlPreset | null =>
  TEST_URL_PRESETS.find((preset) => preset.id === id) ?? null;
