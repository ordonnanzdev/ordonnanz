import type { ConnectionView } from "./daemonApi";
import type { DesktopPlatform } from "./platform";

const RECENT_SECONDS = 5 * 60;
const TORRENT_APPS = new Set([
  "bittorrent", "deluge", "deluged", "qbittorrent", "qbittorrent-nox", "rtorrent",
  "transmission", "transmission-daemon", "transmission-gtk", "transmission-qt",
  "utorrent", "µtorrent",
]);

export const WINDOWS_UPDATE_SUFFIXES = ["windowsupdate.com", "update.microsoft.com", "dl.delivery.mp.microsoft.com"];

export const MAC_UPDATE_HOSTS = new Set([
  "ig.apple.com", "skl.apple.com", "swcdn.apple.com", "swdist.apple.com",
  "swdownload.apple.com", "swscan.apple.com", "updates.cdn-apple.com",
  "updates-http.cdn-apple.com",
]);

export const LINUX_UPDATE_HOSTS: ReadonlyMap<string, string> = new Map([
  ["archive.ubuntu.com", "Ubuntu package updates"],
  ["ports.ubuntu.com", "Ubuntu package updates"],
  ["security.ubuntu.com", "Ubuntu package updates"],
  ["deb.debian.org", "Debian package updates"],
  ["security.debian.org", "Debian package updates"],
  ["download.fedoraproject.org", "Fedora package updates"],
  ["mirrors.fedoraproject.org", "Fedora package updates"],
  ["download.opensuse.org", "openSUSE package updates"],
  ["geo.mirror.pkgbuild.com", "Arch Linux package updates"],
  ["fastly.mirror.pkgbuild.com", "Arch Linux package updates"],
  ["dl-cdn.alpinelinux.org", "Alpine Linux package updates"],
  ["dl.alpinelinux.org", "Alpine Linux package updates"],
]);

function isTorrentApp(flow: ConnectionView): boolean {
  if (flow.attribution !== "resolved" || !flow.app) return false;
  const executable = flow.app.executable_path?.split(/[\\/]/).pop() || flow.app.name;
  return TORRENT_APPS.has(executable.toLowerCase().replace(/\.exe$/, ""));
}

function updateService(flow: ConnectionView, platform: DesktopPlatform, host: string): string | undefined {
  if (flow.transport !== "tcp" || !/:(80|443)$/.test(flow.destination)) return;
  if (platform === "windows" && WINDOWS_UPDATE_SUFFIXES.some((suffix) => host === suffix || host.endsWith("." + suffix))) {
    return "Windows Update";
  }
  if (platform === "macos" && MAC_UPDATE_HOSTS.has(host)) return "macOS Software Update";
  if (platform === "linux") return LINUX_UPDATE_HOSTS.get(host);
}

export interface ConnectionRecommendation {
  service: string;
  host: string;
  destination: string;
  transport: string;
}

/** Match only observed two-way Direct traffic. A route decision alone proves no reachability. */
export function connectionRecommendations(flows: readonly ConnectionView[], platform: DesktopPlatform, now: number) {
  const verified = new Map<string, ConnectionRecommendation>();
  let torrentDetected = false;
  for (const flow of flows) {
    const age = now - flow.started_at;
    if (!(age >= 0 && age <= RECENT_SECONDS) || !flow.destination) continue;
    if (flow.transport !== "tcp" && flow.transport !== "udp") continue;
    const torrent = !/:53$/.test(flow.destination) && isTorrentApp(flow);
    torrentDetected ||= torrent;
    const host = flow.domain?.toLowerCase().replace(/\.$/, "") ?? "";
    const service = torrent ? "Torrent app traffic" : updateService(flow, platform, host);
    if (!service || verified.has(service)) continue;
    if (flow.decision !== "direct" || !(flow.bytes_up > 0 && flow.bytes_down > 0)) continue;
    const finished = flow.state === "closed" && (flow.close_reason === "eof" || flow.close_reason === "idle");
    if (flow.state !== "active" && !finished) continue;
    verified.set(service, { service, host, destination: flow.destination, transport: flow.transport });
  }
  return { torrentDetected, verified: [...verified.values()] };
}
