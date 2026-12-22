export const ALLOWED_SCREENS = [
  "connection", "profiles", "logs", "connections",
  "gaming",
  "testing", "routing", "route-tester", "network-testing", "dns", "core", "settings", "onboarding", "diagnostics",
] as const;
export type DeepLinkScreen = (typeof ALLOWED_SCREENS)[number];

const SHARE_SCHEMES = ["vless://", "trojan://", "ss://", "vmess://", "hysteria2://", "hy2://"];
const MAX_LEN = 4096;

export type DeepLinkAction =
  | { action: "show"; screen: DeepLinkScreen }
  | { action: "import"; link: string; requires_confirmation: true }
  | { action: "connect"; profile: string | null; requires_confirmation: true }
  | { action: "route_test"; target: string; network: "tcp" | "udp"; port: number };

const decode = (raw: string): string | null => {
  try {
    const decoded = decodeURIComponent(raw).replaceAll("+", " ");
    return decoded;
  } catch {
    return null;
  }
};

export const parseDeepLink = (input: string): DeepLinkAction | null => {
  const text = input.trim();
  if (!text || text.length > MAX_LEN) return null;
  if (/[\u0000-\u001f\u007f\s]/.test(text)) return null;
  if (!text.startsWith("ordonnanz://")) return null;
  const rest = text.slice("ordonnanz://".length);
  const withoutFragment = rest.split("#")[0] ?? "";
  const [path = "", query = ""] = withoutFragment.split("?", 2);
  const segments = path.split("/").filter(Boolean);
  const action = segments[0] ?? "";
  const params = new Map<string, string>();
  for (const pair of query.split("&").filter(Boolean)) {
    const [rawKey, rawValue = ""] = pair.split("=", 2);
    const key = decode(rawKey);
    const value = decode(rawValue);
    if (key === null || value === null) return null;
    if (!params.has(key)) params.set(key, value);
  }
  if (action === "show") {
    const screen = segments.length > 1 ? decode(segments[1]) : params.get("screen") ?? null;
    if (segments.length > 2 || !screen || !(ALLOWED_SCREENS as readonly string[]).includes(screen)) {
      return null;
    }
    return { action: "show", screen: screen as DeepLinkScreen };
  }
  if (action === "import") {
    if (segments.length > 1) return null;
    const link = params.get("link");
    if (!link || link.length > MAX_LEN || /[\u0000-\u001f\u007f]/.test(link)) return null;
    if (!SHARE_SCHEMES.some((scheme) => link.startsWith(scheme))) return null;
    return { action: "import", link, requires_confirmation: true };
  }
  if (action === "connect") {
    if (segments.length > 1) return null;
    const profile = params.get("profile") ?? null;
    if (profile !== null && (!/^[A-Za-z0-9._-]{1,64}$/.test(profile))) return null;
    return { action: "connect", profile, requires_confirmation: true };
  }
  if (action === "route" || action === "route-test") {
    if (segments.length > 1) return null;
    const target = params.get("target");
    if (!target || target.length > 253 || /\s/.test(target)) return null;
    const network = params.get("network") ?? "tcp";
    if (network !== "tcp" && network !== "udp") return null;
    const portText = params.get("port") ?? "443";
    if (!/^\d{1,5}$/.test(portText)) return null;
    const port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { action: "route_test", target, network, port };
  }
  return null;
};
