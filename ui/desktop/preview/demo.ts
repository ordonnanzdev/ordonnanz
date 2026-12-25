import type { BridgeCommand, PreflightReport, ProfileView, RecoveryReport, StatusResponse } from "../src/bridge/types";
import type { CoreInstallStatus, CoreUpdateStatus } from "../src/bridge/client";
import type {
  ConnectionView,
  ConnectionsResponse,
  ConnectionsSummary,
  DnsQueryResponse,
  DnsStatusResponse,
  EventEntry,
  GamingStatus,
  LogEntry,
  RoutingLogEntry,
  SettingsDocument,
  SubscriptionView,
  TestJobView,
} from "../src/daemonApi";

// This script runs before the app in the browser previews only.
(() => {
  const layout = (document.currentScript as HTMLScriptElement | null)?.dataset.layout;
  if (layout !== "compact" && layout !== "detailed") return;
  const previewParams = new URLSearchParams(location.search);
  const fresh = previewParams.get("fresh") === "1";
  const keepStored = previewParams.get("keep") === "1";
  if (fresh) {
    localStorage.removeItem("ordonnanz.desktop.onboarding");
    localStorage.removeItem("ordonnanz.desktop.layout");
    localStorage.removeItem("ordonnanz.desktop.uiMode");
    localStorage.removeItem("ordonnanz.desktop.dismissedTips");
    localStorage.removeItem("ordonnanz.desktop.sidebarConnectionPanel");
  } else if (!keepStored) {
    localStorage.setItem("ordonnanz.desktop.onboarding", "completed");
    localStorage.setItem("ordonnanz.desktop.layout", layout);
    try { localStorage.removeItem("ordonnanz.desktop.uiMode"); } catch {}
  }

  const previewTheme = previewParams.get("theme");
  const previewDirection = previewParams.get("dir") === "rtl" ? "rtl" : "auto";
  const previewGaming = previewParams.get("gaming");
  const previewNotice = previewParams.get("notice") !== "0";
  const previewTraffic = previewParams.get("traffic") ?? "both";
  const previewMode = previewParams.get("mode");
  const previewConnections = previewParams.get("conn");
  const previewProfilesInvalid = previewParams.get("profiles") === "invalid";
  let previewNoticeSent = false;
  const appearance = previewTheme === "dark" ? "dark" : "light";
  const themePack = previewTheme === "dark" ? "midnight" : "daylight";
  const previewScale = Number(previewParams.get("scale"));
  const previewFont = Number(previewParams.get("font"));
  const fontSize = Number.isFinite(previewFont) && previewFont > 0
    ? Math.max(10, Math.min(24, Math.round(previewFont)))
    : Number.isFinite(previewScale) && previewScale > 0
      ? Math.max(10, Math.min(24, Math.round(14 * previewScale / 100)))
      : 14;
  const previewUi = previewParams.get("ui");
  if (previewUi === "advanced" || previewUi === "basic") {
    localStorage.setItem("ordonnanz.desktop.uiMode", previewUi);
  }

  const bodyOf = (value: unknown): Record<string, unknown> =>
    value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
  const str = (value: unknown, fallback = ""): string => typeof value === "string" ? value : fallback;
  const bool = (value: unknown, fallback = false): boolean => typeof value === "boolean" ? value : fallback;
  const slugOf = (name: string): string =>
    name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "profile";
  const configSource = (config: Record<string, unknown>): string => JSON.stringify(config, null, 2) + "\n";

  const defaults: SettingsDocument = {
    schema_version: 1,
    appearance: { theme_pack: themePack, appearance, accent: "gold", density: "comfortable", motion: previewParams.get("motion") === "reduced" ? "reduced" : "full", transparency: false, font_size: fontSize, font_family: "system" },
    locale: { language: "en", direction: previewDirection },
    window: { close_to_tray: false, start_minimized: false, keep_core_running_in_background: false, auto_reconnect: false, tray_actions: ["show", "quit"], dock_visibility: "always" },
    connection: {
      mode: previewMode ?? "tun", proxy_port: 2090, allow_lan: false, mtu: 1420, ipv6_policy: "block",
      allow_insecure_tls: false, max_connections: 384, linux_networkmanager_connectivity_workaround: false,
      strict_route: true, reconnect_on_network_change: true, auto_recovery: true, kill_switch: false, private_direct: true,
    },
    testing: { url: "https://check.example/", timeout_secs: 10, concurrency: 4, service_checks: ["dns", "stun", "canary"] },
    subscriptions: { interval_secs: 3600, hwid: "demo-hwid-0001", custom_params: { demo: "preview" } },
    logging: { level: "info", hide_lines: "", max_lines: 5000 },
    integrations: { api_port: 8787, api_path: "/api", remote_bind: false },
    updates: { auto_check: false, channel: "stable" },
    native_surfaces: { target_profile: "Demo Harbor", allow_actions: false, show_profile_name: true, refresh_minutes: 15, widget_icon: "app" },
    shortcuts: { enabled: true, show_hints: true, vim_keys: true, bindings: {} },
    security: { post_quantum_policy: "warn", dismissed_tips: [] },
  };
  let settings = structuredClone(defaults);

  const capabilities = [
    { key: "connection.tun", supported: true, detail: "Simulated TUN helper is installed and ready." },
    { key: "connection.system_proxy", supported: true, detail: "Simulated system proxy integration is available." },
    { key: "connection.kill_switch", supported: true, detail: "Simulated TUN helper supports kill switch protection." },
    { key: "connection.native_vpn", supported: true, detail: "Simulated native system extension is activated." },
    { key: "connection.optimizer", supported: true, detail: "Simulated Optimizer mode is available." },
    { key: "connection.windows_helper", supported: true, detail: "Simulated Windows helper service is running." },
    { key: "connection.linux_helper", supported: true, detail: "Simulated Linux helper is running." },
    { key: "connection.linux_tools", supported: true, detail: "Simulated ip and nft tools are installed." },
    { key: "connection.linux_init", supported: true, detail: "Simulated systemd user service and helper unit are active." },
    { key: "connection.linux_dns", supported: true, detail: "Simulated tunneled DNS capture is available." },
    { key: "connection.linux_profile", supported: true, detail: "Profiles are managed by ordonnanz in the simulated preview." },
    { key: "integrations.remote_bind", supported: true, detail: "Simulated remote bind capability." },
  ];

  interface DemoProfile {
    name: string;
    path: string;
    group: string;
    outbound: string;
    config: Record<string, unknown>;
  }

  const vlessConfig = (server: string): Record<string, unknown> => ({
    // Synthetic documentation example profile.
    config_version: 1,
    log: { level: "info" },
    outbounds: [{
      type: "vless",
      tag: "proxy",
      server,
      server_port: 443,
      uuid: "11111111-1111-4111-8111-111111111111",
      flow: "xtls-rprx-vision",
      encryption: "none",
      tls: {
        server_name: "www.example.com",
        fingerprint: "chrome",
        reality: { public_key: "demo-reality-public-key", short_id: "a1b2c3d4", spider_x: "/" },
      },
    }],
    route: {
      rules: [{ domain_suffix: ["example"], outbound: "direct" }],
      final: "proxy",
    },
  });

  const demoProfiles: DemoProfile[] = [
    { name: "Demo Harbor", path: "profiles/demo-harbor.ordn", group: "local", outbound: "VLESS", config: vlessConfig("edge.example.com") },
    {
      name: "Demo Orchard", path: "profiles/demo-orchard.ordn", group: "local", outbound: "Trojan",
      config: {
        config_version: 1,
        outbounds: [{
          type: "trojan", tag: "proxy", server: "orchard.example.com", server_port: 443, password: "demo-trojan-password",
          tls: { server_name: "orchard.example.com", fingerprint: "chrome" },
          transport: { type: "ws", path: "/demo", host: "orchard.example.com" },
        }],
        route: { rules: [{ domain_suffix: ["example"], outbound: "direct" }], final: "proxy" },
      },
    },
    {
      name: "Demo Beacon", path: "profiles/demo-beacon.ordn", group: "local", outbound: "Shadowsocks 2022",
      config: {
        config_version: 1,
        outbounds: [{ type: "shadowsocks", tag: "proxy", server: "beacon.example.com", server_port: 8388, method: "2022-blake3-aes-128-gcm", password: "demo-shadowsocks-password" }],
        route: { rules: [], final: "proxy" },
      },
    },
    {
      name: "Demo Ridge", path: "profiles/demo-ridge.ordn", group: "work", outbound: "Hysteria 2",
      config: {
        config_version: 1,
        outbounds: [{ type: "hysteria2", tag: "proxy", server: "ridge.example.com", server_port: 8443, password: "demo-hysteria-password", tls: { server_name: "ridge.example.com", fingerprint: "chrome" } }],
        route: { rules: [], final: "proxy" },
      },
    },
    {
      name: "Demo Meadow", path: "profiles/demo-meadow.ordn", group: "work", outbound: "TUIC",
      config: {
        config_version: 1,
        outbounds: [{ type: "tuic", tag: "proxy", server: "meadow.example.com", server_port: 8443, uuid: "22222222-2222-4222-8222-222222222222", password: "demo-tuic-password", tls: { server_name: "meadow.example.com", fingerprint: "chrome" } }],
        route: { rules: [], final: "proxy" },
      },
    },
    {
      name: "Demo Relay", path: "profiles/demo-relay.ordn", group: "Demo Subscription", outbound: "VMess",
      config: {
        config_version: 1,
        outbounds: [{ type: "vmess", tag: "proxy", server: "relay.example.com", server_port: 443, uuid: "33333333-3333-4333-8333-333333333333", encryption: "aes-128-gcm", tls: { server_name: "relay.example.com", fingerprint: "chrome" } }],
        route: { rules: [], final: "proxy" },
      },
    },
    {
      name: "Demo Foothill", path: "profiles/demo-foothill.ordn", group: "Demo Subscription", outbound: "Trojan",
      config: {
        config_version: 1,
        outbounds: [{ type: "trojan", tag: "proxy", server: "foothill.example.com", server_port: 443, password: "demo-foothill-password", tls: { server_name: "foothill.example.com", fingerprint: "chrome" } }],
        route: { rules: [], final: "proxy" },
      },
    },
  ];
  const customGroups = new Set<string>();
  const profileLabel = (config: Record<string, unknown>): string => {
    const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];
    const first = bodyOf(outbounds[0]);
    switch (str(first.type)) {
      case "vless": return "VLESS";
      case "vmess": return "VMess";
      case "trojan": return "Trojan";
      case "shadowsocks": return "Shadowsocks 2022";
      case "hysteria2": return "Hysteria 2";
      case "wireguard": return "WireGuard";
      case "tuic": return "TUIC";
      case "anytls": return "AnyTLS";
      case "socks": return "SOCKS5";
      case "http": return "HTTP CONNECT";
      default: return "Custom";
    }
  };
  const primaryTag = (config: Record<string, unknown>): string => {
    const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];
    return str(bodyOf(outbounds[0]).tag, "proxy");
  };

  const parseJsoncLoose = (source: string): Record<string, unknown> | null => {
    const cleaned = source
      .split("\n")
      .map((line) => line.replace(/^\s*\/\/.*$/, ""))
      .join("\n")
      .replace(/,(\s*[}\]])/g, "$1");
    try {
      const parsed: unknown = JSON.parse(cleaned);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null;
    } catch {
      return null;
    }
  };

  const configFromLink = (source: string): { name: string; config: Record<string, unknown> } | null => {
    const trimmed = source.trim();
    if (trimmed.startsWith("{")) {
      const config = parseJsoncLoose(trimmed);
      if (!config) return null;
      const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];
      if (outbounds.length === 0) return null;
      return { name: str(config.name, "Imported Demo Profile"), config };
    }
    const scheme = trimmed.split("://", 1)[0];
    if (!trimmed.includes("://")) return null;
    const withoutScheme = trimmed.slice(scheme.length + 3);
    const [main, hash = ""] = withoutScheme.split("#", 2);
    const name = hash ? decodeURIComponent(hash) : `Demo ${scheme.toUpperCase()} Profile`;
    const [authority, queryString = ""] = main.split("?", 2);
    const at = authority.lastIndexOf("@");
    const credential = at >= 0 ? authority.slice(0, at) : "demo-credential";
    const hostPort = at >= 0 ? authority.slice(at + 1) : authority;
    const hostColon = hostPort.lastIndexOf(":");
    const server = hostColon > 0 ? hostPort.slice(0, hostColon) : hostPort;
    const port = hostColon > 0 ? Number(hostPort.slice(hostColon + 1)) : 443;
    const params = new URLSearchParams(queryString);
    if (!server) return null;
    if (scheme === "vless") {
      const security = params.get("security") ?? "reality";
      const tls = security === "reality"
        ? { server_name: params.get("sni") ?? server, fingerprint: params.get("fp") ?? "chrome", reality: { public_key: params.get("pbk") ?? "demo-reality-public-key", short_id: params.get("sid") ?? "", spider_x: "/" } }
        : security === "tls"
          ? { server_name: params.get("sni") ?? server, fingerprint: params.get("fp") ?? "chrome" }
          : undefined;
      return {
        name,
        config: {
          config_version: 1,
          outbounds: [{
            type: "vless", tag: "proxy", server, server_port: Number.isFinite(port) ? port : 443, uuid: credential,
            ...(params.get("flow") ? { flow: params.get("flow") } : {}),
            encryption: params.get("encryption") ?? "none",
            ...(tls ? { tls } : {}),
          }],
          route: { rules: [], final: "proxy" },
        },
      };
    }
    if (scheme === "trojan") {
      return {
        name,
        config: {
          config_version: 1,
          outbounds: [{ type: "trojan", tag: "proxy", server, server_port: Number.isFinite(port) ? port : 443, password: credential, tls: { server_name: params.get("sni") ?? server, fingerprint: params.get("fp") ?? "chrome" } }],
          route: { rules: [], final: "proxy" },
        },
      };
    }
    if (scheme === "hysteria2" || scheme === "hy2") {
      return {
        name,
        config: {
          config_version: 1,
          outbounds: [{ type: "hysteria2", tag: "proxy", server, server_port: Number.isFinite(port) ? port : 8443, password: credential, tls: { server_name: params.get("sni") ?? server, fingerprint: "chrome" } }],
          route: { rules: [], final: "proxy" },
        },
      };
    }
    if (scheme === "tuic") {
      return {
        name,
        config: {
          config_version: 1,
          outbounds: [{ type: "tuic", tag: "proxy", server, server_port: Number.isFinite(port) ? port : 8443, uuid: credential, password: "demo-tuic-password", tls: { server_name: params.get("sni") ?? server, fingerprint: "chrome" } }],
          route: { rules: [], final: "proxy" },
        },
      };
    }
    if (scheme === "ss") {
      return {
        name,
        config: {
          config_version: 1,
          outbounds: [{ type: "shadowsocks", tag: "proxy", server, server_port: Number.isFinite(port) ? port : 8388, method: "2022-blake3-aes-128-gcm", password: credential }],
          route: { rules: [], final: "proxy" },
        },
      };
    }
    return null;
  };

  const linkForProfile = (profile: DemoProfile): string => {
    const config = profile.config;
    const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];
    const outbound = bodyOf(outbounds[0]);
    const server = str(outbound.server, "edge.example.com");
    const port = typeof outbound.server_port === "number" ? outbound.server_port : 443;
    const name = encodeURIComponent(profile.name);
    switch (str(outbound.type)) {
      case "vless": {
        const tls = bodyOf(outbound.tls);
        const reality = bodyOf(tls.reality);
        return `vless://${str(outbound.uuid, "11111111-1111-4111-8111-111111111111")}@${server}:${port}?encryption=none&flow=${str(outbound.flow)}&security=${Object.keys(reality).length ? "reality" : "tls"}&sni=${str(tls.server_name, server)}&fp=${str(tls.fingerprint, "chrome")}&pbk=${str(reality.public_key)}&sid=${str(reality.short_id)}&type=tcp#${name}`;
      }
      case "trojan":
        return `trojan://${str(outbound.password, "demo-password")}@${server}:${port}?sni=${str(bodyOf(outbound.tls).server_name, server)}&type=tcp#${name}`;
      case "hysteria2":
        return `hysteria2://${str(outbound.password, "demo-password")}@${server}:${port}?sni=${str(bodyOf(outbound.tls).server_name, server)}#${name}`;
      case "tuic":
        return `tuic://${str(outbound.uuid, "demo-uuid")}:${str(outbound.password, "demo-password")}@${server}:${port}?sni=${str(bodyOf(outbound.tls).server_name, server)}#${name}`;
      case "shadowsocks":
        return `ss://2022-blake3-aes-128-gcm:${str(outbound.password, "demo-password")}@${server}:${port}#${name}`;
      case "vmess":
        return `vmess://${btoa(JSON.stringify({ v: "2", ps: profile.name, add: server, port, id: str(outbound.uuid, "33333333-3333-4333-8333-333333333333"), scy: "auto" }))}`;
      default:
        return `demo://${slugOf(profile.name)}@${server}:${port}#${name}`;
    }
  };

  const profilesResponse = (): ProfileView[] => demoProfiles.map((profile) => ({
    name: profile.name,
    path: profile.path,
    group: profile.group,
    active: profile.name === status.profile,
    valid: !previewProfilesInvalid,
    outbound: profile.outbound,
    error: previewProfilesInvalid ? "Demo validation error: server is required." : null,
  }));

  let subscriptions: SubscriptionView[] = [{
    name: "Demo Subscription",
    url_hash: "sha256:9f2c41d7demo",
    interval_secs: 3600,
    enabled: true,
    allow_private: false,
    filters: { include: [], exclude: ["expired"], protocols: ["vless", "trojan"] },
    status: "updated",
    last_checked_at: Math.floor(Date.now() / 1000) - 420,
    last_revision: 7,
    profile_count: 2,
    profile_ids: ["Demo Relay", "Demo Foothill"],
    last_error: null,
  }];

  const profileGroups = () => {
    const names = new Set<string>(["local", "work", ...customGroups]);
    for (const profile of demoProfiles) names.add(profile.group);
    for (const subscription of subscriptions) names.add(subscription.name);
    return [...names].map((name) => ({
      name,
      count: demoProfiles.filter((profile) => profile.group === name).length,
      active: status.profile !== null && demoProfiles.some((profile) => profile.group === name && profile.name === status.profile),
      subscription_managed: subscriptions.some((subscription) => subscription.name === name),
    }));
  };

  const status: StatusResponse = {
    state: "idle", profile: null, since: null, generation: 1, bytes_up: 0, bytes_down: 0,
    lifetime_bytes_up: 32768, lifetime_bytes_down: 262144,
    active_connections: 0, resolver: null, last_exit_reason: null, last_profile: demoProfiles[0].name,
  };
  const demoNow = Math.floor(Date.now() / 1000);
  const previewState = previewParams.get("state");
  const initialActive = previewState === null || previewState === "connected";
  if (initialActive) {
    status.state = "active";
    status.profile = demoProfiles[0].name;
    status.since = demoNow - 180;
    status.generation = 3;
    status.bytes_up = 18432;
    status.bytes_down = 148480;
    status.lifetime_bytes_up = 51200;
    status.lifetime_bytes_down = 409600;
    status.active_connections = 4;
    status.resolver = "127.0.0.1:5353";
    status.session_bytes_by_decision = {
      proxy: { up: 15360, down: 122880 }, direct: { up: 3072, down: 25600 }, blocked: { up: 0, down: 0 },
    };
    status.post_quantum = { key_exchange: "hybrid", authentication: "classical", protocol: "vless", downgraded: false, policy: "warn" };
    status.tls_negotiations = [{ outbound: "proxy", key_exchange: "hybrid", reality_pqv_verified: false }];
  } else if (previewState === "starting") {
    status.state = "starting";
    status.profile = demoProfiles[0].name;
    status.since = demoNow - 5;
    status.startup_stage = "routes";
    status.resolver = "127.0.0.1:5353";
  } else if (previewState === "stopping") {
    status.state = "stopping";
    status.profile = demoProfiles[0].name;
    status.since = demoNow - 30;
    status.generation = 2;
    status.bytes_up = 4096;
    status.bytes_down = 32768;
    status.active_connections = 2;
    status.resolver = "127.0.0.1:5353";
    status.session_bytes_by_decision = {
      proxy: { up: 3072, down: 24576 }, direct: { up: 1024, down: 8192 }, blocked: { up: 0, down: 0 },
    };
  } else if (previewState === "error") {
    status.profile = demoProfiles[0].name;
    status.state = "error";
    status.last_exit_reason = "not connected; failing invariants: [LI-11]; torn down";
    status.reconnect_pending = false;
  } else if (previewState === "reconnecting") {
    status.state = "error";
    status.profile = demoProfiles[0].name;
    status.last_exit_reason = "Waiting for DNS to resolve the VPN server";
    status.reconnect_pending = true;
  }
  if (previewConnections !== null) {
    if (previewConnections === "missing") delete status.active_connections;
    else if (Number.isFinite(Number(previewConnections))) {
      status.active_connections = Math.max(0, Math.round(Number(previewConnections)));
    }
  }

  let lastTrafficTick = Date.now();
  const previewTrafficStartedAt = lastTrafficTick;
  let previewResetApplied = false;
  const sampleStatus = (): StatusResponse => {
    if (status.state !== "active") return status;
    const now = Date.now();
    if (previewTraffic === "zero") return status;
    if (previewTraffic === "reset" && !previewResetApplied && now - previewTrafficStartedAt > 1400) {
      previewResetApplied = true;
      lastTrafficTick = now;
      status.bytes_up = 0;
      status.bytes_down = 0;
      status.session_bytes_by_decision = {
        proxy: { up: 0, down: 0 }, direct: { up: 0, down: 0 }, blocked: { up: 0, down: 0 },
      };
      return status;
    }
    if (previewTraffic === "stop" && now - previewTrafficStartedAt > 1600) return status;
    const delta = Math.min(1.5, Math.max(0, (now - lastTrafficTick) / 1000));
    const elapsed = now / 1000 - (status.since ?? now / 1000);
    let downRate = Math.max(0, 3900 + Math.round(1500 * Math.sin(elapsed / 2.2)));
    let upRate = Math.max(0, 900 + Math.round(350 * Math.sin(elapsed / 3.1 + 1.1)));
    if (previewTraffic === "upload") downRate = 0;
    else if (previewTraffic === "download") upRate = 0;
    else if (previewTraffic === "low") { upRate = 900; downRate = 2400; }
    else if (previewTraffic === "medium") { upRate = 40 * 1024; downRate = 180 * 1024; }
    else if (previewTraffic === "high") { upRate = 620 * 1024; downRate = 2 * 1024 * 1024; }
    lastTrafficTick = now;
    if (delta > 0) {
      const upDelta = Math.round(upRate * delta);
      const downDelta = Math.round(downRate * delta);
      const decision = status.session_bytes_by_decision ?? {
        proxy: { up: 0, down: 0 }, direct: { up: 0, down: 0 }, blocked: { up: 0, down: 0 },
      };
      const proxy = { up: decision.proxy.up, down: decision.proxy.down };
      const direct = { up: decision.direct.up, down: decision.direct.down };
      if (settings.connection.mode === "optimizer") {
        direct.up += upDelta;
        direct.down += downDelta;
      } else {
        proxy.up += upDelta;
        proxy.down += downDelta;
      }
      status.bytes_up += upDelta;
      status.bytes_down += downDelta;
      status.session_bytes_by_decision = { ...decision, proxy, direct };
    }
    return status;
  };

  const activeTrafficBytes = (): { session: { up: number; down: number }; decisions: { proxy: { up: number; down: number }; direct: { up: number; down: number }; blocked: { up: number; down: number } } } => {
    const decisions = status.session_bytes_by_decision ?? {
      proxy: { up: 0, down: 0 }, direct: { up: 0, down: 0 }, blocked: { up: 0, down: 0 },
    };
    return { session: { up: status.bytes_up, down: status.bytes_down }, decisions };
  };

  const activeFlows = (): ConnectionView[] => status.state !== "active" ? [] : [
    {
      id: 1, transport: "tcp", source: "192.0.2.10:52000", destination: "192.0.2.42:443",
      domain: "workspace.example", outbound: "proxy", rule: 1, bytes_up: 18432, bytes_down: 132096,
      started_at: demoNow - 90, decision: "proxy", ingress: "tun", stage: "domain", state: "active",
      attribution: "resolved", app: { name: "Demo Browser", executable_path: "/Applications/Demo Browser.app/Contents/MacOS/Demo Browser", bundle_id: "com.example.demo-browser", pid: 4101 },
    },
    {
      id: 2, transport: "udp", source: "192.0.2.10:52001", destination: "192.0.2.1:1234",
      domain: "game.example", outbound: "proxy", rule: 2, bytes_up: 28672, bytes_down: 49152,
      started_at: demoNow - 70, decision: "proxy", ingress: "tun", stage: "process", state: "active",
      attribution: "resolved", app: { name: "Demo Arena", executable_path: "/Applications/Demo Arena.app/Contents/MacOS/Demo Arena", bundle_id: "com.example.demo-arena", pid: 4222 },
    },
    {
      id: 3, transport: "tcp", source: "192.0.2.10:52002", destination: "192.0.2.60:443",
      domain: "updates.example", outbound: "direct", rule: 0, bytes_up: 4096, bytes_down: 24576,
      started_at: demoNow - 45, decision: "direct", ingress: "tun", stage: "domain", state: "active",
      attribution: "resolved", app: { name: "Demo Updater", executable_path: "/Applications/Demo Updater.app/Contents/MacOS/Demo Updater", bundle_id: "com.example.demo-updater", pid: 4333 },
    },
    {
      id: 4, transport: "tcp", source: "192.0.2.10:52003", destination: "192.0.2.99:443",
      domain: null, outbound: "reject", rule: 5, bytes_up: 0, bytes_down: 0,
      started_at: demoNow - 15, decision: "block", ingress: "tun", stage: "ip", state: "active",
      attribution: "unknown", app: null,
    },
  ];

  const recentFlows = (): ConnectionView[] => [
    {
      id: 101, transport: "tcp", source: "192.0.2.10:51990", destination: "192.0.2.70:443",
      domain: "cdn.example", outbound: "proxy", rule: 1, bytes_up: 2048, bytes_down: 16384,
      started_at: demoNow - 220, closed_at: demoNow - 120, close_reason: "idle timeout", decision: "proxy",
      ingress: "tun", stage: "domain", state: "closed", attribution: "resolved",
      app: { name: "Demo Browser", executable_path: "/Applications/Demo Browser.app/Contents/MacOS/Demo Browser", bundle_id: "com.example.demo-browser", pid: 4101 },
    },
    {
      id: 102, transport: "tcp", source: "192.0.2.10:51970", destination: "192.0.2.41:80",
      domain: "status.example", outbound: "direct", rule: 0, bytes_up: 512, bytes_down: 2048,
      started_at: demoNow - 300, closed_at: demoNow - 160, close_reason: "closed by app", decision: "direct",
      ingress: "tun", stage: "domain", state: "closed", attribution: "resolved",
      app: { name: "Demo Updater", executable_path: "/Applications/Demo Updater.app/Contents/MacOS/Demo Updater", bundle_id: "com.example.demo-updater", pid: 4333 },
    },
    {
      id: 103, transport: "udp", source: "192.0.2.10:51950", destination: "192.0.2.99:53",
      domain: "tracker.example", outbound: "reject", rule: 5, bytes_up: 0, bytes_down: 0,
      started_at: demoNow - 260, closed_at: demoNow - 260, close_reason: "blocked by policy", decision: "block",
      ingress: "tun", stage: "domain", state: "closed", attribution: "unknown", app: null,
    },
    {
      id: 104, transport: "tcp", source: "192.0.2.10:51920", destination: "198.51.100.7:8443",
      domain: null, outbound: "unknown", rule: null, bytes_up: 128, bytes_down: 256,
      started_at: demoNow - 410, closed_at: demoNow - 390, close_reason: "route decision not observed", decision: "unknown",
      ingress: "local_proxy", stage: null, state: "closed", attribution: "unsupported", app: null,
    },
  ];

  const flowCounts = (flows: ConnectionView[]): ConnectionsSummary["active"] => {
    const counts: ConnectionsSummary["active"] = { direct: 0, proxy: 0, blocked: 0, pending: 0, unknown: 0 };
    for (const flow of flows) {
      switch (flow.decision) {
        case "direct": counts.direct += 1; break;
        case "proxy": counts.proxy += 1; break;
        case "block": counts.blocked += 1; break;
        case "pending": counts.pending += 1; break;
        default: counts.unknown += 1; break;
      }
    }
    return counts;
  };

  const connectionsResponse = (): ConnectionsResponse => {
    const active = activeFlows();
    const recent = recentFlows();
    const sessionFlows = [...active, ...recent];
    const bytes = activeTrafficBytes();
    const browserApp = { name: "Demo Browser", executable_path: "/Applications/Demo Browser.app/Contents/MacOS/Demo Browser", bundle_id: "com.example.demo-browser", pid: 4101 };
    const arenaApp = { name: "Demo Arena", executable_path: "/Applications/Demo Arena.app/Contents/MacOS/Demo Arena", bundle_id: "com.example.demo-arena", pid: 4222 };
    const updaterApp = { name: "Demo Updater", executable_path: "/Applications/Demo Updater.app/Contents/MacOS/Demo Updater", bundle_id: "com.example.demo-updater", pid: 4333 };
    return {
      connections: active,
      recent,
      total: active.length,
      generation: status.generation,
      summary: {
        active: flowCounts(active),
        session: flowCounts(sessionFlows),
        session_bytes: bytes.decisions,
      },
      apps: [
        { app: browserApp, attribution: "resolved", active_flows: status.state === "active" ? 1 : 0, session_flows: 2, bytes_up: 20480, bytes_down: 148480 },
        { app: arenaApp, attribution: "resolved", active_flows: status.state === "active" ? 1 : 0, session_flows: 1, bytes_up: 28672, bytes_down: 49152 },
        { app: updaterApp, attribution: "resolved", active_flows: status.state === "active" ? 1 : 0, session_flows: 2, bytes_up: 4608, bytes_down: 26624 },
        { app: null, attribution: "unknown", active_flows: 0, session_flows: 2, bytes_up: 128, bytes_down: 256 },
      ],
    };
  };

  const trafficUsage = () => {
    const bytes = activeTrafficBytes();
    return {
      active_profile: status.profile,
      session_bytes_up: bytes.session.up,
      session_bytes_down: bytes.session.down,
      lifetime_bytes_up: 51200 + 32768,
      lifetime_bytes_down: 409600 + 262144,
      current_month: "2026-12",
      profiles: [
        { profile: "Demo Harbor", bytes_up: 18432, bytes_down: 148480 },
        { profile: "Demo Orchard", bytes_up: 9216, bytes_down: 65536 },
        { profile: "Demo Relay", bytes_up: 2048, bytes_down: 12288 },
      ],
      months: [
        { month: "2026-12", bytes_up: 29696, bytes_down: 226304, profiles: [
          { profile: "Demo Harbor", bytes_up: 18432, bytes_down: 148480 },
          { profile: "Demo Orchard", bytes_up: 9216, bytes_down: 65536 },
          { profile: "Demo Relay", bytes_up: 2048, bytes_down: 12288 },
        ] },
        { month: "2026-11", bytes_up: 18432, bytes_down: 172032, profiles: [
          { profile: "Demo Harbor", bytes_up: 12288, bytes_down: 131072 },
          { profile: "Demo Ridge", bytes_up: 6144, bytes_down: 40960 },
        ] },
        { month: "2026-10", bytes_up: 8192, bytes_down: 98304, profiles: [
          { profile: "Demo Beacon", bytes_up: 8192, bytes_down: 98304 },
        ] },
      ],
    };
  };

  const dns: DnsStatusResponse = {
    mode: "system",
    servers: [
      { tag: "local-system", address: "192.0.2.53", path: "local" },
      { tag: "remote-doh", address: "https://resolver.example/dns-query", path: "tunnel" },
      { tag: "backup-doh", address: "https://backup.example/dns-query", path: "tunnel" },
    ],
    final_server: "remote-doh",
    cache_entries: 12,
    generation: 3,
    udp_dns_available: true,
    encrypted_dns_fallback: true,
    local_preference: "automatic",
    remote_preference: "automatic",
    local_server: "local-system",
    remote_server: "remote-doh",
    rules: [
      { server: "local-system", domain_suffix: ["local.example"], domain_keyword: [] },
      { server: "remote-doh", domain_suffix: ["stream.example"], domain_keyword: [] },
    ],
    resolver_options: [
      { id: "automatic", label: "Automatic", scope: "local", address: "192.0.2.53", protocol: "system", available: true, note: "Uses the physical network resolver and any applied country bypass." },
      { id: "udp://192.0.2.54:53", label: "Demo Local DNS", scope: "local", address: "192.0.2.54", protocol: "udp", available: true, note: null },
      { id: "custom", label: "Custom local address", scope: "local", address: "", protocol: "custom", available: true, note: null },
      { id: "automatic", label: "Automatic", scope: "remote", address: "https://resolver.example/dns-query", protocol: "system", available: true, note: "Uses encrypted DNS inside the tunnel." },
      { id: "demo-doh", label: "Demo DoH Resolver", scope: "remote", address: "https://resolver.example/dns-query", protocol: "doh", available: true, note: null },
      { id: "demo-dot", label: "Demo DoT Resolver", scope: "remote", address: "tls://resolver.example:853", protocol: "dot", available: true, note: null },
      { id: "udp://192.0.2.53:53", label: "Demo UDP Resolver", scope: "remote", address: "192.0.2.53", protocol: "udp", available: true, note: null },
      { id: "custom", label: "Custom remote address", scope: "remote", address: "", protocol: "custom", available: true, note: null },
    ],
  };

  const routingOutbounds = [
    {
      type: "vless", tag: "proxy", server: "edge.example.com", server_port: 443,
      uuid: "11111111-1111-4111-8111-111111111111", flow: "xtls-rprx-vision", encryption: "none",
      tls: { server_name: "www.example.com", fingerprint: "chrome", reality: { public_key: "demo-reality-public-key", short_id: "a1b2c3d4", spider_x: "/" } },
    },
    {
      type: "trojan", tag: "orchard", server: "orchard.example.com", server_port: 443, password: "demo-trojan-password",
      tls: { server_name: "orchard.example.com", fingerprint: "chrome" },
      transport: { type: "ws", path: "/demo", host: "orchard.example.com" },
    },
    {
      type: "hysteria2", tag: "ridge", server: "ridge.example.com", server_port: 8443, password: "demo-hysteria-password",
      tls: { server_name: "ridge.example.com", fingerprint: "chrome" },
    },
    {
      type: "tuic", tag: "meadow", server: "meadow.example.com", server_port: 8443,
      uuid: "22222222-2222-4222-8222-222222222222", password: "demo-tuic-password",
      tls: { server_name: "meadow.example.com", fingerprint: "chrome" },
    },
  ];
  let routingGeneration = 3;
  let routingConfig: Record<string, unknown> = {
    config_version: 1,
    log: { level: "info" },
    outbounds: routingOutbounds,
    route: {
      rules: [
        { domain_suffix: ["local.example", "example"], outbound: "direct" },
        { ip_cidr: ["198.51.100.0/24", "192.0.2.0/24"], outbound: "direct" },
        { domain: ["community.example"], outbound: "direct" },
        { process_name: ["Demo Browser"], outbound: "proxy" },
        { ip_cidr: ["192.0.2.99/32"], outbound: "reject" },
        { domain_suffix: ["blocked.example"], outbound: "reject" },
        { domain_suffix: ["stream.example"], balancer: "pool-eu" },
        { geosite: ["category-games"], outbound: "proxy" },
      ],
      balancers: [
        { tag: "pool-eu", members: ["proxy", "orchard"], strategy: "least_ping", fallback: "ridge" },
        { tag: "pool-mixed", members: ["ridge", "meadow"], strategy: "round_robin", fallback: "direct" },
      ],
      observatory: {
        mode: "background", subject_selector: ["proxy", "orchard", "ridge", "meadow"],
        probe_url: "https://check.example/", probe_interval: "10s",
      },
      final: "proxy",
    },
  };

  const balancerStatus = () => ({
    generation: routingGeneration,
    groups: [
      { tag: "pool-eu", strategy: "least_ping", members: ["proxy", "orchard"], fallback: "ridge", last_selection: { outcome: "member", outbound: "proxy" } },
      { tag: "pool-mixed", strategy: "round_robin", members: ["ridge", "meadow"], fallback: "direct", last_selection: { outcome: "fallback", outbound: "direct" } },
    ],
    outbounds: [
      { tag: "proxy", health: "healthy", age_ms: 1200, latency_ms: 28, samples: 12, failures: 0 },
      { tag: "orchard", health: "healthy", age_ms: 900, latency_ms: 41, samples: 12, failures: 0 },
      { tag: "ridge", health: "stale", age_ms: 8200, latency_ms: 64, samples: 5, failures: 0 },
      { tag: "meadow", health: "unreachable", age_ms: 30000, latency_ms: null, samples: 8, failures: 5 },
    ],
  });

  let coreInstalledFlag = true;
  const pathTargets = [
    { id: "zsh", label: "Zsh", file: "~/.zshrc", configured: true, can_remove: true },
    { id: "bash", label: "Bash", file: "~/.bashrc", configured: false, can_remove: false },
    { id: "windows", label: "Windows", file: "HKCU\\Environment", configured: false, can_remove: false },
  ];
  const installedCore = (): CoreInstallStatus => ({
    platform: "macos", binaries_dir: "~/.local/bin", man_dir: "~/.local/share/man/man1", docs_dir: "~/.local/share/ordonnanz/docs",
    binaries: [
      { name: "ordonnanz", installed: coreInstalledFlag, path: "~/.local/bin/ordonnanz" },
      { name: "ordonnanzd", installed: coreInstalledFlag, path: "~/.local/bin/ordonnanzd" },
      { name: "ordonnanz-helper", installed: coreInstalledFlag, path: "~/.local/bin/ordonnanz-helper" },
      { name: "ordonnanz-server", installed: coreInstalledFlag, path: "~/.local/bin/ordonnanz-server" },
      { name: "ordonnanz-mcp", installed: coreInstalledFlag, path: "~/.local/bin/ordonnanz-mcp" },
    ],
    missing_binaries: coreInstalledFlag ? [] : ["ordonnanz", "ordonnanzd", "ordonnanz-helper", "ordonnanz-server", "ordonnanz-mcp"],
    installed: coreInstalledFlag,
    man_pages_installed: coreInstalledFlag,
    docs_installed: coreInstalledFlag,
    man_pages: ["ordonnanz.1", "ordonnanzd.1", "ordonnanzd-config.5", "ordonnanz-helper.8"],
    doc_count: 12,
    path_entry: "~/.local/bin",
    path_configured: pathTargets.some((target) => target.configured),
    path_targets: pathTargets.map((target) => ({ ...target })),
    source_dir: null,
    source_missing: [],
    can_install: !coreInstalledFlag,
    can_uninstall: coreInstalledFlag,
  });

  let coreUpdate: CoreUpdateStatus = {
    app_version: "0.1.0-demo",
    bundled_version: "0.2.0-demo",
    bundled_bytes: 12800000,
    running_version: "0.1.0-demo",
    running_bytes: 12100000,
    core_running: status.state === "active",
    running_core_stale: previewParams.get("update") !== "0",
    running_core_managed: true,
    installed_core_present: true,
    installed_version: "0.1.0-demo",
    installed_bytes: 12100000,
    installed_core_stale: previewParams.get("update") !== "0",
    update_available: previewParams.get("update") !== "0",
    can_apply: true,
    detail: "A newer demo core is bundled with this simulated app build.",
  };

  const logEntries: LogEntry[] = [
    { at: demoNow - 3600, level: "info", message: "Core ready in simulated preview; settings loaded." },
    { at: demoNow - 3590, level: "info", message: "Profiles validated: 7 profiles in 3 groups." },
    { at: demoNow - 3580, level: "info", message: "TUN helper authorized; full-device capture is ready." },
    { at: demoNow - 3550, level: "info", message: "Subscription Demo Subscription refreshed (revision 7)." },
    { at: demoNow - 3500, level: "info", message: "Routing configuration applied at generation 3." },
    { at: demoNow - 3400, level: "info", message: "DNS pipeline ready: remote-doh over the tunnel, local-system direct." },
    { at: demoNow - 3200, level: "warn", message: "Network change detected on en0; reconnecting Demo Harbor." },
    { at: demoNow - 3150, level: "info", message: "Tunnel DNS check passed with resolver 127.0.0.1:5353." },
    { at: demoNow - 3000, level: "info", message: "Flow 1 proxy established: workspace.example via rule #2." },
    { at: demoNow - 2600, level: "info", message: "Flow 3 direct: updates.example matched rule #1." },
    { at: demoNow - 2100, level: "warn", message: "Flow 4 blocked by policy: 192.0.2.99:443 matched rule #5." },
    { at: demoNow - 1200, level: "info", message: "Optimizer prioritized demo-game.example over ordinary traffic." },
    { at: demoNow - 600, level: "info", message: "Settings saved: logging level info, max lines 5000." },
    { at: demoNow - 200, level: "debug", message: "Live traffic sample updated: 4 active connections." },
  ];
  const routingLogEntries: RoutingLogEntry[] = [
    { at: demoNow - 3500, level: "info", category: "router", message: "Applied routing generation 3 with 4 outbounds and 8 rules." },
    { at: demoNow - 3200, level: "info", category: "router", message: "Rule #1 matched domain suffix example → direct." },
    { at: demoNow - 3000, level: "info", category: "connection", message: "Flow 1 routed via proxy rule #2 (stage domain)." },
    { at: demoNow - 2950, level: "info", category: "inbound", message: "TUN flow 192.0.2.10:52000 → workspace.example:443 accepted." },
    { at: demoNow - 2900, level: "info", category: "outbound", message: "Proxy outbound proxy connected to edge.example.com:443 over REALITY." },
    { at: demoNow - 2850, level: "info", category: "dns", message: "Resolved workspace.example via remote-doh in 12 ms." },
    { at: demoNow - 2600, level: "info", category: "connection", message: "Flow 3 routed via direct rule #1 (stage domain)." },
    { at: demoNow - 2400, level: "warn", category: "router", message: "Rule #5 rejected 192.0.2.99:443 before any data was forwarded." },
    { at: demoNow - 2100, level: "info", category: "connection", message: "Blocked flow 4 recorded with zero bytes." },
    { at: demoNow - 1500, level: "info", category: "dns", message: "Stream request stream.example selected balancer pool-eu." },
    { at: demoNow - 900, level: "info", category: "outbound", message: "Balancer pool-eu selected proxy (least_ping)." },
    { at: demoNow - 400, level: "debug", category: "connection", message: "Closed flow 101 cdn.example: idle timeout." },
  ];
  const eventEntries: EventEntry[] = [
    { at: demoNow - 3600, kind: "up", detail: "Demo Harbor connected at generation 1." },
    { at: demoNow - 3200, kind: "network_change", detail: "Network changed on en0; reconnecting." },
    { at: demoNow - 3150, kind: "reconnect_waiting", detail: "Waiting for the VPN server on the restored network." },
    { at: demoNow - 3100, kind: "reconnected", detail: "Reconnected with Demo Harbor at generation 2." },
    { at: demoNow - 2400, kind: "route_apply", detail: "Routing configuration applied at generation 3." },
    { at: demoNow - 600, kind: "settings_save", detail: "Settings updated: logging level info." },
    { at: demoNow - 300, kind: "recovery", detail: "Auto Recovery finished: needs_confirmation for Demo Proxy Tool." },
    { at: demoNow - 120, kind: "profile_test", detail: "Profile test passed for Demo Harbor (URL 204)." },
  ];

  const recoveryFinding = {
    scenario: "macos-port53-conflict",
    severity: "warning" as const,
    evidence: "Demo Proxy Tool is listening on UDP 0.0.0.0:53 and may conflict with tunneled DNS.",
    owner: { transport: "udp" as const, address: "0.0.0.0:53", pid: 6120, process_name: "Demo Proxy Tool", service_name: null, app_label: "Demo Proxy Tool" },
    risk: "needs_confirmation" as const,
    action: "Close Demo Proxy Tool, verify port 53 is released, and retry the connection.",
    confirmation_token: "demo-confirmation-token-1",
  };
  const freshRecoveryReport = (): RecoveryReport => ({
    id: "demo-recovery-001",
    trigger: "failed_connect",
    platform: "macos",
    profile: demoProfiles[0].name,
    started_at: demoNow - 3300,
    finished_at: demoNow - 3290,
    outcome: "needs_confirmation",
    attempts: 1,
    findings: [recoveryFinding],
    pending_confirmations: [recoveryFinding],
    actions: [{
      scenario: recoveryFinding.scenario,
      action: "Wait for confirmation before closing Demo Proxy Tool.",
      status: "awaiting_confirmation",
      detail: "Port 53 is held by Demo Proxy Tool (PID 6120).",
      at: demoNow - 3290,
    }],
    summary: "Demo Proxy Tool is holding the local DNS port. Confirm to close it and reconnect.",
  });
  let recoveryReport: RecoveryReport = freshRecoveryReport();
  let recoveryFlow: "idle" | "armed" | "awaiting" | "confirmed" = "idle";
  status.recovery = {
    report_id: recoveryReport.id,
    outcome: "needs_confirmation",
    attempts: 1,
    pending_confirmations: 1,
    summary: recoveryReport.summary,
  };
  // Keep the passive recovery prompt dismissed at first so the preview opens on the
  // requested page; Diagnostics and Connection can still open the confirmation dialog.
  window.setTimeout(() => {
    window.dispatchEvent(new CustomEvent("ordonnanz-recovery-dismiss", {
      detail: { token: recoveryFinding.confirmation_token },
    }));
  }, 400);

  const gamingBase = (): GamingStatus => {
    const full = previewGaming !== "1";
    const legacy = previewGaming === "3";
    const titles = full ? [
      { id: "poe2", name: "Path of Exile 2", game: true, service: "game.example", region: "Gateway", running: true, publisher: "Demo Studio", group: "gaming" as const, geo_tags: ["geosite:games", "geoip:games"] },
      { id: "cs2", name: "Demo Arena", game: true, service: "arena.example", region: "Edge", running: false, publisher: "Demo Arena", group: "gaming" as const },
      { id: "discord", name: "Discord", game: false, service: "chat.example", region: "Relay", running: true, publisher: "Demo Chat", group: "communication" as const, geo_tags: ["geosite:discord"] },
      { id: "telegram", name: "Telegram", game: false, service: "chat2.example", region: "Edge", running: false, publisher: "Demo Chat", group: "communication" as const },
      { id: "reddit", name: "Reddit", game: false, service: "social.example", region: "Edge", running: false, publisher: "Demo Social", group: "social" as const },
      { id: "bluesky", name: "Demo Social", game: false, service: "social2.example", region: "Edge", running: false, publisher: "Demo Social", group: "social" as const },
      { id: "chatgpt", name: "Demo AI Assistant", game: false, service: "ai.example", region: "Edge", running: false, publisher: "Demo AI", group: "ai" as const, geo_tags: ["geosite:openai", "geoip:openai"] },
      { id: "claude", name: "Demo AI Helper", game: false, service: "ai2.example", region: "Edge", running: false, publisher: "Demo AI", group: "ai" as const },
      { id: "codex", name: "Demo Editor", game: false, service: "dev.example", region: "Edge", running: false, publisher: "Demo Dev", group: "development" as const },
      { id: "cursor", name: "Demo Cursor", game: false, service: "dev2.example", region: "Edge", running: false, publisher: "Demo Dev", group: "development" as const },
      { id: "netflix", name: "Demo Streaming", game: false, service: "stream.example", region: "Edge", running: false, publisher: "Demo Stream", group: "streaming" as const },
      { id: "disneyplus", name: "Demo Plus", game: false, service: "stream2.example", region: "Edge", running: false, publisher: "Demo Stream", group: "streaming" as const },
      { id: "steam", name: "Steam", game: false, service: "store.example", region: "Service edge", running: true, publisher: "Valve", group: "downloads" as const },
      { id: "dropbox", name: "Demo Storage", game: false, service: "files.example", region: "Edge", running: false, publisher: "Demo Storage", group: "downloads" as const },
      {
        id: "custom:demo-helper", name: "Demo Helper", game: false, service: "", region: "", running: true,
        publisher: "Custom app", custom: true, process: "demo-helper", route: "observe" as const,
        rules: [{ destination: "telemetry.example", route: "vpn" as const }],
      },
    ] : [
      { id: "poe2", name: "Path of Exile 2", game: true, service: "game.example", region: "Gateway", running: true, publisher: "Demo Studio", group: "gaming" as const },
      { id: "steam", name: "Steam", game: false, service: "store.example", region: "Service edge", running: true, publisher: "Valve", group: "downloads" as const },
    ];
    const flows = full ? [
      { id: 1, title: "poe2", destination: "192.0.2.1:1234", transport: "udp", outbound: "proxy", priority: true, interactive: true, first_reply_ms: 26, bytes_up: 52400, bytes_down: 148000, stage: "gaming", region_hint: "Frankfurt", source: "app" as const, geo_match: "geosite" as const },
      { id: 2, title: "discord", destination: "192.0.2.20:50000", transport: "udp", outbound: "proxy", priority: false, interactive: true, first_reply_ms: 18, bytes_up: 12000, bytes_down: 34000, stage: "communication", region_hint: "Amsterdam", source: "app" as const, focus: "responsive" as const },
      { id: 3, title: "steam", destination: "192.0.2.10:443", transport: "tcp", outbound: "proxy", priority: false, interactive: false, first_reply_ms: 42, bytes_up: 820000, bytes_down: 12400000, stage: "downloads", region_hint: "Frankfurt", source: "app" as const, focus: "standard" as const },
      { id: 4, title: "custom:demo-helper", destination: "192.0.2.60:443", transport: "tcp", outbound: "proxy", priority: false, interactive: false, first_reply_ms: 35, bytes_up: 4096, bytes_down: 32768, stage: "discovery", region_hint: null, source: "app" as const },
    ] : [
      { id: 1, title: "poe2", destination: "192.0.2.1:1234", transport: "udp", outbound: "proxy", priority: true, interactive: true, first_reply_ms: 26, bytes_up: 50, bytes_down: 90, stage: "gaming", region_hint: "Frankfurt", source: "app" as const },
    ];
    const downloads = full ? [
      { title: "steam", category: "store", token: "store", host: "store.steampowered.com", address: "192.0.2.10:443", tested: true, checking: false, cooldown: false, fresh: true, direct_ms: 50, vpn_ms: 145, recommended: true, outbound: null, direct_status: "200", vpn_status: "200" },
      { title: "steam", category: "downloads", token: "downloads", host: "cdn.example", address: "192.0.2.11:443", tested: false, checking: false, cooldown: false, fresh: true, direct_ms: null, vpn_ms: null, recommended: false, outbound: null, direct_status: null, vpn_status: null },
      { title: "steam", category: "community", token: "community", host: "community.example", address: "192.0.2.12:443", tested: true, checking: false, cooldown: false, fresh: true, direct_ms: 42, vpn_ms: 120, recommended: true, outbound: "direct", direct_status: "200", vpn_status: "200", domain_direct: true },
      { title: "discord", category: "voice", token: "voice", host: "voice.example", address: "192.0.2.20:443", tested: true, checking: false, cooldown: false, fresh: true, direct_ms: null, vpn_ms: 88, recommended: false, outbound: null, direct_status: "tls", vpn_status: "200" },
    ] : [
      { title: "steam", category: "store", token: "store", host: "store.steampowered.com", address: "192.0.2.10:443", tested: true, checking: false, cooldown: false, fresh: true, direct_ms: 50, vpn_ms: 145, recommended: true, outbound: null, direct_status: "200", vpn_status: "200" },
    ];
    const domainRoutes = full ? [
      { title: "steam", category: "store", token: "store", host: "store.steampowered.com", subdomains: false, enabled: false },
      { title: "steam", category: "downloads", token: "downloads", host: "cdn.example", subdomains: true, enabled: false },
      { title: "steam", category: "community", token: "community", host: "community.example", subdomains: false, enabled: true },
      { title: "discord", category: "voice", token: "voice", host: "voice.example", subdomains: false, enabled: false },
    ] : [
      { title: "steam", category: "store", token: "store", host: "store.steampowered.com", subdomains: false, enabled: false },
    ];
    return {
      available: true,
      active: true,
      enabled: true,
      measured_groups: true,
      update_seconds: 0,
      ...(legacy ? {} : { profile: "gaming" as const }),
      service_keepalive: false,
      geo_loaded: full ? ["geosite:openai"] : [],
      geo_loading: null,
      geo_error: null,
      session: "demo-session",
      titles,
      flows,
      downloads,
      domain_routes: domainRoutes,
      optimizer_direct_domains: full ? [{ host: "community.example", subdomains: false }] : [],
      preferences: full ? {
        poe2: { id: "poe2", region: "Frankfurt", ping_ms: 26, priority: true, always_priority: true },
        discord: { id: "discord", region: "", ping_ms: null, priority: false, always_priority: true },
        "custom:demo-helper": { id: "custom:demo-helper", region: "", ping_ms: null, priority: false, always_priority: false },
      } : {},
      observed: full ? {
        "custom:demo-helper": [
          { host: "api.example", ip: "192.0.2.60", transport: "tcp", outbound: "proxy", bytes_up: 4096, bytes_down: 32768 },
          { host: null, ip: "198.51.100.20", transport: "udp", outbound: "proxy", bytes_up: 512, bytes_down: 2048 },
        ],
      } : {},
      traffic_priority: { downloads: true, downloads_over_apps: true, video: true, media: true },
    };
  };
  let gaming: GamingStatus = gamingBase();

  const apiCredentials = {
    identities: [{ id: "DEMO-SIGN-0001", label: "Demo Development Certificate (simulated)" }],
    setup: {
      identities: [{ id: "DEMO-SIGN-0001", label: "Demo Development Certificate (simulated)" }],
      app_profiles: ["Ordonnanz Demo App.mobileprovision"],
      extension_profiles: ["Ordonnanz Demo Tunnel.mobileprovision"],
    },
  };

  let scopedRouteRemoved: { interface: string; gateway: string } | null = null;
  const cleanedOrphans = new Set<string>();

  const networkMap = () => {
    const defaultRoutes = [
      { family: "ipv4", destination: "default", gateway: "192.0.2.1", interface: "en0", metric: 100, flags: ["U", "G", "S"] },
      { family: "ipv6", destination: "default", gateway: "fe80::1%utun4", interface: "utun4", metric: 0, flags: ["U", "G", "I"] },
    ].filter((route) => !(scopedRouteRemoved && route.interface === scopedRouteRemoved.interface && route.gateway === scopedRouteRemoved.gateway));
    return {
      platform: "macos",
      hostname: "demo-workstation",
      generated_at: Math.floor(Date.now() / 1000),
      default_routes: defaultRoutes,
      interfaces: [
        { name: "en0", description: "Wi-Fi (demo network)", kind: "wifi", up: true, mac_address: "02:00:00:00:00:01", mtu: 1500, addresses: [{ family: "ipv4", address: "192.0.2.10", prefix_len: 24 }, { family: "ipv6", address: "2001:db8::10", prefix_len: 64 }] },
        { name: "utun4", description: "Ordonnanz TUN tunnel", kind: "tunnel", up: true, mac_address: null, mtu: 1420, addresses: [{ family: "ipv4", address: "198.51.100.2", prefix_len: 32, scope: "tunnel" }] },
        { name: "lo0", description: "Loopback", kind: "loopback", up: true, mac_address: null, mtu: 16384, addresses: [{ family: "ipv4", address: "127.0.0.1", prefix_len: 8, scope: "host" }] },
        { name: "utun3", description: "Demo VPN interface", kind: "tunnel", up: false, mac_address: null, mtu: 1500, addresses: [] },
      ],
      routes: [
        { family: "ipv4", destination: "default", gateway: "198.51.100.1", interface: "utun4", metric: 0, flags: ["U", "G"] },
        { family: "ipv4", destination: "192.0.2.0/24", gateway: null, interface: "en0", metric: 0, flags: ["U"] },
        { family: "ipv4", destination: "198.51.100.0/24", gateway: null, interface: "utun4", metric: 0, flags: ["U"] },
        { family: "ipv6", destination: "default", gateway: "fe80::1%utun4", interface: "utun4", metric: 0, flags: ["U", "G", "I"] },
        { family: "ipv6", destination: "2001:db8::/32", gateway: null, interface: "en0", metric: 0, flags: ["U"] },
      ],
      dns: { servers: ["192.0.2.53", "https://resolver.example/dns-query"], search_domains: ["example", "local.example"], source: "Demo system resolver" },
      proxy: { http_proxy: "http://127.0.0.1:2090", https_proxy: "http://127.0.0.1:2090", socks_proxy: "socks5://127.0.0.1:2090", auto_config_url: null, bypass: ["localhost", "127.0.0.1", "*.local", "example"], source: "Demo system proxy" },
      detected_apps: [
        { id: "demo-vpn", name: "Demo VPN Client", kind: "vpn", running: true, pids: [5012], ports: [51820], path: "/Applications/Demo VPN.app", sources: ["process", "installed-app"], evidence: ["Process DemoVPN matched a demo VPN name.", "UDP port 51820 is open."] },
        { id: "demo-proxy", name: "Demo Proxy Tool", kind: "proxy", running: false, pids: [], ports: [], path: "/Applications/Demo Proxy.app", sources: ["installed-app"], evidence: ["Installed app bundle found in Applications."] },
      ],
      conflicts: [
        { code: "other-vpn", severity: "warning", app_id: "demo-vpn", app_name: "Demo VPN Client", detail: "utun3", summary: "Another VPN interface utun3 is configured and may compete for routes." },
        { code: "proxy-port", severity: "info", app_id: "demo-proxy", app_name: "Demo Proxy Tool", detail: "127.0.0.1:7890", summary: "Another local proxy listener was found on port 7890." },
      ],
      orphans: [
        { kind: "local-proxy", target: "http://127.0.0.1:7890", pid: 6120, detail: "Demo Proxy Tool", status: "removable", owner: "Demo Proxy Tool", reason: "A local proxy listener from another app is still active." },
        { kind: "tunnel-route", target: "utun9", pid: null, detail: "Demo VPN Client", status: "protected", owner: "Demo VPN Client", reason: "Route belongs to a protected system interface." },
        { kind: "stale-route", target: "198.51.100.0/24", pid: null, detail: null, status: "review", owner: null, reason: "A leftover route points at an inactive tunnel interface." },
      ].filter((orphan) => !cleanedOrphans.has(orphan.kind + ":" + orphan.target)),
      notes: ["Interface, route and process data are synthetic preview values.", "Two demo services matched the detection list."],
    };
  };

  const monitoring = () => ({
    platform: "macos",
    hostname: "demo-workstation",
    generated_at: Math.floor(Date.now() / 1000),
    storage: {
      profiles_dir: "~/Library/Application Support/ordonnanz/profiles",
      state_dir: "~/Library/Application Support/ordonnanz/state",
      total_bytes: 18432000,
      config_bytes: 12480,
      config_files: 8,
      locations: [
        { category: "profiles", label: "Local profiles", path: "~/Library/Application Support/ordonnanz/profiles", bytes: 24576, files: 5, exists: true, note: "3 local and work profiles" },
        { category: "subscription-profiles", label: "Subscription profiles", path: "~/Library/Application Support/ordonnanz/profiles/subscriptions", bytes: 16384, files: 2, exists: true, note: "Demo Subscription" },
        { category: "rule-sets", label: "Rule-set cache", path: "~/Library/Application Support/ordonnanz/state/rule-sets", bytes: 14200000, files: 12, exists: true, note: "4 geosite/geoip caches" },
        { category: "daemon-state", label: "Daemon state", path: "~/Library/Application Support/ordonnanz/state", bytes: 4080000, files: 34, exists: true, note: null },
        { category: "subscriptions", label: "Subscription seeds", path: "~/Library/Application Support/ordonnanz/state/subscriptions", bytes: 1024, files: 1, exists: true, note: null },
        { category: "other-state", label: "Logs and backups", path: "~/Library/Application Support/ordonnanz/state/backups", bytes: 0, files: 0, exists: false, note: "Created after the first backup" },
      ],
      files: [
        { category: "profile", name: "demo-harbor.ordn", path: "profiles/demo-harbor.ordn", bytes: 712, modified_at: demoNow - 86400 },
        { category: "profile", name: "demo-orchard.ordn", path: "profiles/demo-orchard.ordn", bytes: 684, modified_at: demoNow - 72000 },
        { category: "profile", name: "demo-beacon.ordn", path: "profiles/demo-beacon.ordn", bytes: 508, modified_at: demoNow - 60000 },
        { category: "profile", name: "demo-ridge.ordn", path: "profiles/demo-ridge.ordn", bytes: 544, modified_at: demoNow - 54000 },
        { category: "profile", name: "demo-meadow.ordn", path: "profiles/demo-meadow.ordn", bytes: 612, modified_at: demoNow - 48000 },
        { category: "subscription-profile", name: "demo-relay.ordn", path: "profiles/subscriptions/demo-relay.ordn", bytes: 820, modified_at: demoNow - 3600 },
        { category: "subscription-profile", name: "demo-foothill.ordn", path: "profiles/subscriptions/demo-foothill.ordn", bytes: 760, modified_at: demoNow - 3600 },
        { category: "subscription-seed", name: "demo-subscription.json", path: "state/subscriptions/demo-subscription.json", bytes: 1024, modified_at: demoNow - 3600 },
      ],
    },
    processes: [
      { pid: 4812, ppid: 4800, name: "ordonnanz-desktop", role: "desktop", executable: "/Applications/Ordonnanz.app/Contents/MacOS/ordonnanz-desktop", executable_bytes: 18400000, state: "running", cpu_percent: 1.8, memory_bytes: 148000000, virtual_memory_bytes: 1600000000, disk_read_bytes: 2400000, disk_write_bytes: 640000, gpu_percent: 2.4, uptime_secs: 5400, notes: ["Simulated measurements"] },
      { pid: 4819, ppid: 4812, name: "ordonnanzd", role: "daemon", executable: "~/.local/bin/ordonnanzd", executable_bytes: 12800000, state: "running", cpu_percent: 0.6, memory_bytes: 42000000, virtual_memory_bytes: 512000000, disk_read_bytes: 512000, disk_write_bytes: 160000, gpu_percent: null, uptime_secs: 5390, notes: [] },
      { pid: 4790, ppid: 1, name: "ordonnanz-helper", role: "helper", executable: "/Library/PrivilegedHelperTools/ordonnanz-helper", executable_bytes: 3200000, state: "running", cpu_percent: 0.1, memory_bytes: 9400000, virtual_memory_bytes: 64000000, disk_read_bytes: 32000, disk_write_bytes: 16000, gpu_percent: null, uptime_secs: 86000, notes: [] },
      { pid: 5402, ppid: 4819, name: "ordonnanz-tunnel", role: "tunnel-session", executable: "/Applications/Ordonnanz.app/Contents/MacOS/ordonnanz-core", executable_bytes: 16200000, state: "running", cpu_percent: 2.7, memory_bytes: 86000000, virtual_memory_bytes: 2100000000, disk_read_bytes: 1200000, disk_write_bytes: 320000, gpu_percent: 1.2, uptime_secs: 420, notes: ["Active for Demo Harbor"] },
    ],
    gpus: [{ name: "Demo Graphics Adapter", utilization_percent: 18.5, memory_used_bytes: 1610612736, memory_total_bytes: 8589934592, source: "demo-sensor" }],
    total_cpu_percent: 5.2,
    total_memory_bytes: 285000000,
    notes: ["GPU metrics come from the simulated preview sensor.", "Disk counters are lifetime totals reported by the demo process table."],
  });

  const importSources = {
    sources: [
      {
        id: "demo-vpn-app",
        name: "Demo VPN App",
        path: "~/Library/Application Support/Demo VPN App/profiles",
        profiles: [
          { id: "demo-vpn-tokyo", name: "Demo VPN App – Tokyo", kind: "vless", importable: true, detail: "VLESS share link found in profile file." },
          { id: "demo-vpn-local", name: "Demo VPN App – Local", kind: "socks", importable: false, detail: "Skipped: local SOCKS proxy is not a VPN server." },
        ],
        delete_source_supported: true,
        delete_source_note: null,
      },
      {
        id: "demo-proxy-client",
        name: "Demo Proxy Client",
        path: "~/Library/Application Support/DemoProxyClient",
        profiles: [
          { id: "demo-proxy-lisbon", name: "Demo Proxy Client – Lisbon", kind: "trojan", importable: true, detail: "Trojan profile parsed from the demo subscription cache." },
        ],
        delete_source_supported: false,
        delete_source_note: "Demo Proxy Client keeps its profile file after import.",
      },
    ],
    notes: ["Read 2 profile folders in the simulated preview.", "Skipped entries stay in the other app."],
  };

  const seededTests = (): TestJobView[] => [
    {
      id: 12, kind: "url", status: "pass", created_at: demoNow - 900, started_at: demoNow - 899, finished_at: demoNow - 898, error: null,
      result: { reused_connection: false, connect_ms: 18, tls_ms: 24, response_ms: 34, latency_ms: 76, status_code: 204, exit_ip: "198.51.100.24", download_bps: null, upload_bps: null, service_results: [], detail: "HTTP 204 from https://check.example/ via Demo Harbor." },
    },
    {
      id: 13, kind: "dns", status: "pass", created_at: demoNow - 880, started_at: demoNow - 879, finished_at: demoNow - 878, error: null,
      result: { latency_ms: 12, status_code: null, exit_ip: null, download_bps: null, upload_bps: null, service_results: [], detail: "DNS answer: 192.0.2.42 for check.example via remote-doh." },
    },
    {
      id: 14, kind: "tcp_download", status: "pass", created_at: demoNow - 860, started_at: demoNow - 859, finished_at: demoNow - 858, error: null,
      result: { latency_ms: 42, status_code: 200, exit_ip: null, download_bps: 4200000, upload_bps: null, service_results: [], detail: "TCP download sample 4.2 Mbps through Demo Harbor." },
    },
    {
      id: 15, kind: "tcp_upload", status: "pass", created_at: demoNow - 840, started_at: demoNow - 839, finished_at: demoNow - 838, error: null,
      result: { latency_ms: 38, status_code: 200, exit_ip: null, download_bps: null, upload_bps: 1260000, service_results: [], detail: "TCP upload sample 1.26 Mbps through Demo Harbor." },
    },
    {
      id: 16, kind: "services", status: "pass", created_at: demoNow - 820, started_at: demoNow - 819, finished_at: demoNow - 817, error: null,
      result: {
        latency_ms: 64, status_code: null, exit_ip: "198.51.100.24", download_bps: null, upload_bps: null,
        service_results: [
          { name: "dns", status: "pass", detail: "Resolved check.example to 192.0.2.42." },
          { name: "stun", status: "pass", detail: "STUN mapping observed on 198.51.100.24:3478." },
          { name: "canary", status: "pass", detail: "Canary HTTPS 204 in 38 ms." },
        ],
        detail: "3 of 3 service checks passed.",
      },
    },
    {
      id: 17, kind: "udp_download", status: "fail", created_at: demoNow - 800, started_at: demoNow - 799, finished_at: demoNow - 794, error: "UDP echo endpoint timed out; the simulated preview reports failure honestly.", result: null,
    },
    {
      id: 18, kind: "exit_ip", status: "pass", created_at: demoNow - 780, started_at: demoNow - 779, finished_at: demoNow - 777, error: null,
      result: { latency_ms: 26, status_code: null, exit_ip: "198.51.100.24", download_bps: null, upload_bps: null, service_results: [], detail: "Exit IP observed through Demo Harbor: 198.51.100.24." },
    },
  ];
  let tests: TestJobView[] = seededTests();
  let testId = 19;

  const makeTestJob = (id: number, request: Record<string, unknown>): TestJobView => {
    const kind = str(request.kind, "url");
    const testUrl = str(request.url, "https://check.example/");
    const base = {
      id, kind, status: "pass", created_at: Math.floor(Date.now() / 1000), started_at: Math.floor(Date.now() / 1000),
      finished_at: Math.floor(Date.now() / 1000) + 1, error: null,
    };
    const result = (): TestJobView["result"] => {
      switch (kind) {
        case "ping":
          return { connect_ms: 14, latency_ms: 18, status_code: null, exit_ip: null, download_bps: null, upload_bps: null, service_results: [], detail: `TCP ping to ${testUrl} completed in 18 ms.` };
        case "dns":
          return { latency_ms: 12, status_code: null, exit_ip: null, download_bps: null, upload_bps: null, service_results: [], detail: "DNS answer: 192.0.2.42 (12 ms)." };
        case "tcp_download":
          return { latency_ms: 42, status_code: 200, exit_ip: null, download_bps: 4200000, upload_bps: null, service_results: [], detail: "TCP download sample 4.2 Mbps through the active profile." };
        case "tcp_upload":
          return { latency_ms: 36, status_code: 200, exit_ip: null, download_bps: null, upload_bps: 1260000, service_results: [], detail: "TCP upload sample 1.26 Mbps through the active profile." };
        case "udp_download":
          return { latency_ms: 32, status_code: null, exit_ip: null, download_bps: 960000, upload_bps: null, service_results: [], detail: "UDP download sample 0.96 Mbps from the first matching reply." };
        case "udp_upload":
          return { latency_ms: 30, status_code: null, exit_ip: null, download_bps: null, upload_bps: 640000, service_results: [], detail: "UDP upload sample 0.64 Mbps confirmed by the first reply." };
        case "exit_ip":
          return { latency_ms: 24, status_code: null, exit_ip: "198.51.100.24", download_bps: null, upload_bps: null, service_results: [], detail: "Exit IP observed through the active profile: 198.51.100.24." };
        case "latency":
        case "gaming_latency":
          return { reused_connection: kind === "gaming_latency", connect_ms: 12, tls_ms: 22, response_ms: 30, latency_ms: 64, status_code: 204, exit_ip: null, download_bps: null, upload_bps: null, service_results: [], detail: "HTTPS 204 in 64 ms through the simulated service test." };
        case "services":
        case "compound": {
          const requested = Array.isArray(request.services) ? request.services.filter((item): item is string => typeof item === "string") : [];
          const names = requested.length ? requested : ["dns", "stun", "canary"];
          const serviceResults = names.map((name) => ({
            name,
            status: "pass",
            detail: name === "dns" ? "Resolved check.example to 192.0.2.42."
              : name === "stun" ? "STUN mapping observed on 198.51.100.24:3478."
                : name === "exit_ip" ? "Exit IP 198.51.100.24."
                  : name === "latency" ? "HTTPS latency 39 ms."
                    : "Canary HTTPS 204 in 38 ms.",
          }));
          return { latency_ms: 64, status_code: null, exit_ip: "198.51.100.24", download_bps: null, upload_bps: null, service_results: serviceResults, detail: `${serviceResults.length} of ${serviceResults.length} service checks passed.` };
        }
        default:
          return { reused_connection: false, connect_ms: 18, tls_ms: 24, response_ms: 34, latency_ms: 76, status_code: 204, exit_ip: "198.51.100.24", download_bps: null, upload_bps: null, service_results: [], detail: `HTTP 204 from ${testUrl} via Demo Harbor.` };
      }
    };
    return { ...base, result: result() };
  };

  const proxyStatus = () => {
    const mode = settings.connection.mode;
    const proxyMode = mode === "system-proxy" || mode === "local-proxy" || mode === "tun+local-proxy" || mode === "tun+system-proxy";
    const running = proxyMode && status.state === "active";
    return {
      running, mode,
      bind: running ? "127.0.0.1:2090" : null,
      port: running ? 2090 : null,
      protocols: running ? ["http", "socks5"] : [],
      detail: running ? "Simulated proxy listener" : "Simulated preview",
    };
  };

  const applyRouting = (config: unknown, dryRun: boolean) => {
    const candidate = bodyOf(config);
    const outbounds = Array.isArray(candidate.outbounds) ? candidate.outbounds : null;
    const route = bodyOf(candidate.route);
    const diagnostics: unknown[] = [];
    if (!outbounds) {
      diagnostics.push({ code: "ORD1001", severity: "error", pointer: "/outbounds", message: "Add at least one outbound." });
    }
    if (!Object.keys(route).length) {
      diagnostics.push({ code: "ORD1002", severity: "error", pointer: "/route", message: "A route object with a final fallback is required." });
    }
    const valid = diagnostics.length === 0;
    if (valid && !dryRun) {
      routingConfig = structuredClone(candidate);
      routingGeneration += 1;
    }
    return {
      valid, dry_run: dryRun, applied: valid && !dryRun,
      generation: routingGeneration, diagnostics,
      diff: valid && !dryRun ? ["route: updated in the simulated preview", "generation: +1"] : [],
    };
  };

  const bypassResponse = (request: Record<string, unknown>) => {
    const base = bodyOf(request.base_config);
    const merged = Object.keys(base).length ? structuredClone(base) : structuredClone(routingConfig);
    const route = bodyOf(merged.route);
    const rules = Array.isArray(route.rules) ? route.rules : [];
    const hasBypass = rules.some((rule) => JSON.stringify(bodyOf(rule).domain_suffix ?? []).includes("bypass.example"));
    if (!hasBypass) rules.push({ domain_suffix: ["bypass.example"], outbound: "direct" });
    route.rules = rules;
    merged.route = route;
    const applied = bool(request.apply, true);
    if (applied) {
      routingConfig = structuredClone(merged);
      routingGeneration += 1;
    }
    return {
      name: "Demo Bypass List",
      source_label: str(request.source, "https://rules.example/demo-bypass.json"),
      config: merged,
      rule_count: rules.length,
      rule_set_count: 1,
      rule_sets: [{ tag: "geosite-demo", source: "https://rules.example/geosite-demo.json", domains: 120, suffixes: 40, keywords: 12, cidrs: 0 }],
      skipped_rules: 0,
      valid: true,
      applied,
      generation: routingGeneration,
      diagnostics: [],
    };
  };

  const routeTrace = (target: string, network: string, port: number) => {
    const lower = target.toLowerCase();
    const generation = routingGeneration;
    if (lower.includes("blocked.example") || target === "192.0.2.99") {
      return {
        target, network, port, generation, outbound: "reject", rule: 5, stage: lower.includes("blocked") ? "domain" : "ip",
        final_answer: false, candidates: 0, rules_checked: 6,
        matches: [
          { rule: 0, outbound: "direct", stage: "domain", result: "skipped" },
          { rule: 2, outbound: "direct", stage: "domain", result: "skipped" },
          { rule: 5, outbound: "reject", stage: "domain", result: "hit" },
        ],
      };
    }
    if (lower.includes("stream.example")) {
      return {
        target, network, port, generation, outbound: "pool-eu", rule: 6, stage: "domain",
        final_answer: false, candidates: 2, rules_checked: 7,
        balancer: { tag: "pool-eu", last_selection: { outcome: "member", outbound: "proxy" } },
        matches: [
          { rule: 0, outbound: "direct", stage: "domain", result: "skipped" },
          { rule: 6, outbound: "pool-eu", stage: "domain", result: "hit" },
        ],
      };
    }
    if (lower.endsWith("local.example") || lower === "example" || lower.endsWith(".example")) {
      return {
        target, network, port, generation, outbound: "direct", rule: 0, stage: "domain",
        final_answer: false, candidates: 0, rules_checked: 1,
        matches: [{ rule: 0, outbound: "direct", stage: "domain", result: "hit" }],
      };
    }
    return {
      target, network, port, generation, outbound: "proxy", rule: null, stage: "final",
      final_answer: true, candidates: 4, rules_checked: 8,
      matches: [
        { rule: 0, outbound: "direct", stage: "domain", result: "skipped" },
        { rule: 1, outbound: "direct", stage: "ip", result: "skipped" },
        { rule: 7, outbound: "proxy", stage: "geosite", result: "skipped" },
      ],
    };
  };

  const dnsQueryResponse = (name: string, qtype: string): DnsQueryResponse => {
    const lower = name.toLowerCase();
    const answers = qtype === "AAAA" ? ["2001:db8::42"] : ["192.0.2.42"];
    if (lower.endsWith("blocked.example")) {
      return {
        name, qtype, status: "blocked", answers: [], source: null, server: null,
        detail: "Blocked by the demo DNS policy before contacting a resolver.", cache_entries: dns.cache_entries,
        route_outbound: "reject", route_rule: 5, route_stage: "domain",
        resolver_address: null, resolver_path: "blocked", latency_ms: 1,
      };
    }
    const local = lower.endsWith("local.example");
    const stream = lower.includes("stream.example");
    return {
      name, qtype, status: "ok", answers,
      source: "demo",
      server: local ? "local-system" : "remote-doh",
      detail: null,
      cache_entries: dns.cache_entries,
      route_outbound: local ? "direct" : "proxy",
      route_rule: local ? 0 : stream ? 6 : null,
      route_stage: local || stream ? "domain" : "final",
      resolver_address: local ? "192.0.2.53" : "https://resolver.example/dns-query",
      resolver_path: local ? "local" : "tunnel",
      latency_ms: local ? 8 : 12,
    };
  };

  const applyDnsPreferences = (body: Record<string, unknown>) => {
    const applyScope = (scope: "remote" | "local", value: unknown) => {
      if (typeof value !== "string" || !value) return;
      const options = dns.resolver_options ?? [];
      const option = options.find((entry) => entry.scope === scope && entry.id === value);
      const path = scope === "remote" ? "tunnel" : "local";
      let address = value;
      if (option) {
        dns[scope === "remote" ? "remote_preference" : "local_preference"] = option.id;
        address = option.address;
        if (option.protocol === "system" || option.id === "automatic") {
          const existing = dns.servers.find((server) => server.path === path && (scope === "remote" ? server.tag.startsWith("remote") : server.tag.startsWith("local")));
          if (existing) {
            if (scope === "remote") dns.remote_server = existing.tag; else dns.local_server = existing.tag;
            dns.generation += 1;
            return;
          }
        }
      } else {
        dns[scope === "remote" ? "remote_preference" : "local_preference"] = value;
      }
      if (scope === "local") dns.local_preference = option ? option.id : value;
      if (scope === "remote") dns.remote_preference = option ? option.id : value;
      let tag = dns.servers.find((server) => server.address === address && server.path === path)?.tag;
      if (!tag) {
        tag = `${scope}-demo-${dns.servers.length + 1}`;
        dns.servers = [...dns.servers, { tag, address, path }];
      }
      if (scope === "remote") dns.remote_server = tag; else dns.local_server = tag;
      dns.generation += 1;
    };
    applyScope("remote", body.remote);
    applyScope("local", body.local);
    return dns;
  };

  const settingsBackup = (request: Record<string, unknown>) => {
    const sections = Array.isArray(request.sections) ? request.sections.filter((item): item is string => typeof item === "string") : [];
    const includeSecrets = bool(request.include_secrets);
    const passphrase = str(request.passphrase);
    if (passphrase) {
      // Well-formed synthetic encrypted container; it is not decryptable outside this preview.
      return {
        schema_version: 2 as const,
        exported_at: Math.floor(Date.now() / 1000),
        format: "ordonnanz-settings-backup",
        algorithm: "chacha20-poly1305",
        kdf: "pbkdf2-hmac-sha256",
        kdf_iterations: 120000,
        salt: "ZGVtby1zYWx0LTAwMDE=",
        nonce: "ZGVtby1ub25jZS0wMQ==",
        ciphertext: "ZGVtby1jaXBoZXJ0ZXh0LTAwMDE=",
      };
    }
    return {
      schema_version: 1,
      exported_at: Math.floor(Date.now() / 1000),
      settings: structuredClone(settings),
      sections,
      include_secrets: includeSecrets,
    };
  };

  const handleDaemon = (method: string, rawPath: string, body: unknown): unknown => {
    const [path, queryString = ""] = rawPath.split("?", 2);
    const query = new URLSearchParams(queryString);
    const parts = path.split("/").filter(Boolean).map((part) => {
      try { return decodeURIComponent(part); } catch { return part; }
    });
    const request = bodyOf(body);
    if (method === "GET" && path === "/v1/settings") return { settings, capabilities };
    if (method === "PUT" && path === "/v1/settings") {
      settings = body as SettingsDocument;
      return { settings, capabilities };
    }
    if (method === "PUT" && path === "/v1/settings/security/tip") {
      const id = str(request.id);
      const dismissed = request.dismissed === true;
      const current = settings.security ?? { post_quantum_policy: "warn" as const, dismissed_tips: [] };
      settings.security = {
        ...current,
        dismissed_tips: dismissed ? [...new Set([...current.dismissed_tips, id])] : current.dismissed_tips.filter((tip) => tip !== id),
      };
      return { settings, capabilities };
    }
    if (method === "POST" && path === "/v1/settings/reset") {
      settings = structuredClone(defaults);
      return { settings, capabilities };
    }
    if (method === "GET" && path === "/v1/settings/capabilities") return { capabilities };
    if (method === "GET" && path === "/v1/settings/backup") {
      return { schema_version: 1, exported_at: Math.floor(Date.now() / 1000), settings: structuredClone(settings), include_secrets: false };
    }
    if (method === "POST" && path === "/v1/settings/backup") return settingsBackup(request);
    if (method === "POST" && path === "/v1/settings/restore") {
      const backup = bodyOf(request.backup);
      if (backup.schema_version === 1) {
        const restored = bodyOf(backup.settings);
        if (Object.keys(restored).length) settings = restored as unknown as SettingsDocument;
      }
      return { settings, capabilities };
    }

    if (path.startsWith("/v1/profiles")) {
      if (method === "GET" && path === "/v1/profiles") return profilesResponse();
      if (method === "GET" && path === "/v1/profiles/groups") return { groups: profileGroups() };
      if (method === "POST" && path === "/v1/profiles/groups") {
        const name = str(request.name).trim();
        if (name) customGroups.add(name);
        return { groups: profileGroups() };
      }
      if (method === "POST" && path === "/v1/profiles/import") {
        const parsed = configFromLink(str(request.source));
        if (!parsed) {
          return {
            valid: false, name: null, path: null, tag: null, losses: [],
            diagnostics: [{ code: "ORD1001", severity: "error", pointer: "/", message: "Source is not a valid share link or JSONC profile." }],
          };
        }
        let name = str(request.name).trim() || parsed.name || "Imported Demo Profile";
        if (demoProfiles.some((profile) => profile.name === name)) {
          let index = 2;
          while (demoProfiles.some((profile) => profile.name === `${name} (${index})`)) index += 1;
          name = `${name} (${index})`;
        }
        const group = str(request.group, "local") || "local";
        const profile: DemoProfile = { name, path: `profiles/${slugOf(name)}.ordn`, group, outbound: profileLabel(parsed.config), config: parsed.config };
        demoProfiles.push(profile);
        return { valid: true, name, path: profile.path, tag: primaryTag(parsed.config), diagnostics: [], losses: [] };
      }
      if (method === "POST" && path === "/v1/profiles/preview-link") {
        const parsed = configFromLink(str(request.source));
        if (!parsed) {
          throw { code: "EINVAL", message: "Share link could not be parsed in the simulated preview.", hint: null, exit: 2, kind: "api" };
        }
        return { name: parsed.name, source: configSource(parsed.config), losses: [] };
      }
      if (method === "POST" && path === "/v1/profiles/check") {
        const config = configFromLink(str(request.source));
        if (!config) {
          return { valid: false, diagnostics: [{ code: "ORD1001", severity: "error", pointer: "/", message: "Profile must be a JSON object with at least one outbound." }] };
        }
        return { valid: true, diagnostics: [] };
      }
      if (method === "POST" && path === "/v1/profiles/format") {
        const source = str(request.source);
        const config = parseJsoncLoose(source);
        const formatted = config ? configSource(config) : source;
        return { formatted, changed: formatted !== source };
      }
      if (parts[0] === "v1" && parts[1] === "profiles" && parts.length >= 3) {
        const name = parts[2];
        const profile = demoProfiles.find((entry) => entry.name === name);
        if (method === "POST" && parts[3] === "group") {
          if (!profile) throw { code: "ENOENT", message: `Profile ${name} was not found in the preview.`, hint: null, exit: 1, kind: "api" };
          profile.group = str(request.name, profile.group);
          return profilesResponse().find((entry) => entry.name === name);
        }
        if (method === "DELETE" && parts.length === 3) {
          const index = demoProfiles.findIndex((entry) => entry.name === name);
          if (index >= 0) demoProfiles.splice(index, 1);
          return { deleted: index >= 0 };
        }
        if (method === "GET" && parts[3] === "export") {
          if (!profile) throw { code: "ENOENT", message: `Profile ${name} was not found in the preview.`, hint: null, exit: 1, kind: "api" };
          const format = query.get("format") === "link" ? "link" : "config";
          return {
            name: profile.name,
            format,
            content: format === "link" ? linkForProfile(profile) : configSource(profile.config),
          };
        }
        if (method === "PUT" && parts.length === 3) {
          if (!profile) throw { code: "ENOENT", message: `Profile ${name} was not found in the preview.`, hint: null, exit: 1, kind: "api" };
          const parsed = configFromLink(str(request.source));
          if (!parsed) {
            return { valid: false, name, path: profile.path, tag: null, losses: [], diagnostics: [{ code: "ORD1001", severity: "error", pointer: "/", message: "Profile must be a JSON object with at least one outbound." }] };
          }
          profile.config = parsed.config;
          profile.outbound = profileLabel(parsed.config);
          return { valid: true, name, path: profile.path, tag: primaryTag(parsed.config), diagnostics: [], losses: [] };
        }
      }
    }

    if (path === "/v1/subscriptions" || path.startsWith("/v1/subscriptions/")) {
      if (method === "GET" && path === "/v1/subscriptions") return { subscriptions };
      if (method === "POST" && path === "/v1/subscriptions") {
        const name = str(request.name).trim() || "Demo Subscription";
        const filters = bodyOf(request.filters);
        const subscription: SubscriptionView = {
          name,
          url_hash: `sha256:${slugOf(name)}demo`,
          interval_secs: typeof request.interval_secs === "number" ? request.interval_secs : settings.subscriptions.interval_secs,
          enabled: bool(request.enabled, true),
          allow_private: bool(request.allow_private),
          filters: {
            include: Array.isArray(filters.include) ? filters.include.filter((item): item is string => typeof item === "string") : [],
            exclude: Array.isArray(filters.exclude) ? filters.exclude.filter((item): item is string => typeof item === "string") : [],
            protocols: Array.isArray(filters.protocols) ? filters.protocols.filter((item): item is string => typeof item === "string") : [],
          },
          status: "idle", last_checked_at: null, last_revision: 0, profile_count: 0, profile_ids: [], last_error: null,
        };
        subscriptions = [...subscriptions.filter((entry) => entry.name !== name), subscription];
        return subscription;
      }
      if (parts[0] === "v1" && parts[1] === "subscriptions" && parts.length >= 3) {
        const name = parts[2];
        const subscription = subscriptions.find((entry) => entry.name === name);
        if (!subscription) throw { code: "ENOENT", message: `Subscription ${name} was not found in the preview.`, hint: null, exit: 1, kind: "api" };
        if (method === "PUT" && parts.length === 3) {
          const filters = bodyOf(request.filters);
          if (typeof request.interval_secs === "number") subscription.interval_secs = request.interval_secs;
          if (typeof request.enabled === "boolean") subscription.enabled = request.enabled;
          if (typeof request.allow_private === "boolean") subscription.allow_private = request.allow_private;
          if (Object.keys(filters).length) {
            subscription.filters = {
              include: Array.isArray(filters.include) ? filters.include.filter((item): item is string => typeof item === "string") : subscription.filters.include,
              exclude: Array.isArray(filters.exclude) ? filters.exclude.filter((item): item is string => typeof item === "string") : subscription.filters.exclude,
              protocols: Array.isArray(filters.protocols) ? filters.protocols.filter((item): item is string => typeof item === "string") : subscription.filters.protocols,
            };
          }
          return subscription;
        }
        if (method === "DELETE" && parts.length === 3) {
          subscriptions = subscriptions.filter((entry) => entry.name !== name);
          return { subscriptions };
        }
        if (method === "POST" && parts[3] === "update") {
          subscription.last_checked_at = Math.floor(Date.now() / 1000);
          subscription.last_revision += 1;
          subscription.status = "updated";
          subscription.last_error = null;
          const added: string[] = [];
          if (subscription.profile_ids.length === 0) {
            const profileName = `${subscription.name} Demo`;
            if (!demoProfiles.some((profile) => profile.name === profileName)) {
              demoProfiles.push({
                name: profileName, path: `profiles/${slugOf(profileName)}.ordn`, group: subscription.name, outbound: "VLESS",
                config: vlessConfig(`${slugOf(subscription.name)}.example.com`),
              });
            }
            subscription.profile_ids = [profileName];
            subscription.profile_count = 1;
            added.push(profileName);
          } else {
            subscription.profile_count = subscription.profile_ids.length;
          }
          return { subscription, changed: added.length > 0, added, updated: [...subscription.profile_ids], removed: [], unchanged: [] };
        }
        if (method === "POST" && parts[3] === "cancel") return { cancelled: true };
        if (method === "POST" && parts[3] === "reveal") return { name, url: `https://provider.example/sub/${slugOf(name)}?token=demo-token` };
      }
    }

    if (path === "/v1/tests" || path.startsWith("/v1/tests/")) {
      if (method === "GET" && path === "/v1/tests") return { jobs: tests, concurrency: 4 };
      if (method === "POST" && path === "/v1/tests") {
        const job = makeTestJob(testId++, request);
        tests = [...tests, job];
        return job;
      }
      if (parts[0] === "v1" && parts[1] === "tests" && parts.length >= 3) {
        const id = Number(parts[2]);
        const job = tests.find((entry) => entry.id === id);
        if (!job) throw { code: "ENOENT", message: `Test job ${parts[2]} was not found in the preview.`, hint: null, exit: 1, kind: "api" };
        if (method === "POST" && parts[3] === "cancel") return { ...job, status: "cancelled" };
        if (method === "GET") return job;
      }
    }

    if (method === "GET" && path === "/v1/proxy") return proxyStatus();
    if (method === "POST" && path === "/v1/apply") return applyRouting(request.config, request.dry_run === true);

    if (path === "/v1/routing/config" && method === "GET") return { config: routingConfig, generation: routingGeneration };
    if (path === "/v1/routing/bypass/catalog" && method === "GET") {
      return {
        presets: [
          { id: "demo-bypass", name: "Demo Bypass List", description: "Direct routing for local and regional example domains, merged into the current document.", source_url: "https://rules.example/demo-bypass.json" },
          { id: "demo-gaming-direct", name: "Demo Gaming Direct", description: "Direct routes for demo game and service domains while proxy rules stay in place.", source_url: "https://rules.example/gaming-direct.json" },
        ],
        formats: ["json", "text", "route-link"],
      };
    }
    if (method === "POST" && path === "/v1/routing/bypass") return bypassResponse(request);
    if (method === "POST" && path === "/v1/routing/bypass/jobs") {
      const result = bypassResponse(request);
      const now = Math.floor(Date.now() / 1000);
      return {
        id: 7, status: "completed", stage: "applying", message: "Bypass list downloaded and applied.",
        progress: 100, downloaded_files: 2, downloaded_bytes: 184320, result, error: null,
        started_at: now, finished_at: now + 1,
      };
    }
    if (method === "GET" && parts[0] === "v1" && parts[1] === "routing" && parts[2] === "bypass" && parts[3] === "jobs" && parts[4]) {
      const result = bypassResponse({ apply: true });
      const now = Math.floor(Date.now() / 1000);
      return {
        id: Number(parts[4]) || 7, status: "completed", stage: "applying", message: "Bypass list downloaded and applied.",
        progress: 100, downloaded_files: 2, downloaded_bytes: 184320, result, error: null,
        started_at: now, finished_at: now + 1,
      };
    }
    if (method === "POST" && path === "/v1/outbounds/test") {
      const server = str(request.server, "edge.example.com");
      const port = typeof request.port === "number" ? request.port : 443;
      return {
        server, port, status: "pass", latency_ms: 32,
        detail: `TCP connection established to ${server}:${port} in 32 ms.`,
      };
    }

    if (method === "GET" && path === "/v1/system/monitoring") return monitoring();
    if (method === "GET" && path === "/v1/network/map") return networkMap();
    if (method === "POST" && path === "/v1/network/orphans/cleanup") {
      const targets = Array.isArray(request.targets) ? request.targets : [];
      const actions = targets.map((target) => {
        const item = bodyOf(target);
        const kind = str(item.kind);
        const key = kind + ":" + str(item.target);
        cleanedOrphans.add(key);
        return {
          kind, target: str(item.target),
          result: "cleared",
          detail: "Simulated cleanup finished in the preview.",
        };
      });
      return { actions };
    }

    if (method === "GET" && path === "/v1/import/sources") return importSources;
    if (method === "POST" && path === "/v1/import/clients") {
      const sourceId = str(request.source_id);
      const source = importSources.sources.find((entry) => entry.id === sourceId);
      const selected = Array.isArray(request.profile_ids) ? request.profile_ids.filter((item): item is string => typeof item === "string") : [];
      const deleteSource = request.delete_source === true;
      if (!source) throw { code: "ENOENT", message: "Import source was not found in the preview.", hint: null, exit: 1, kind: "api" };
      const deletedFiles: string[] = [];
      const profiles = source.profiles.filter((profile) => selected.length === 0 || selected.includes(profile.id)).map((profile) => {
        if (!profile.importable) {
          return { source_profile_id: profile.id, source_name: profile.name, status: "skipped", profile_name: null, detail: profile.detail };
        }
        let profileName = profile.name;
        if (demoProfiles.some((entry) => entry.name === profileName)) {
          let index = 2;
          while (demoProfiles.some((entry) => entry.name === `${profileName} (${index})`)) index += 1;
          profileName = `${profileName} (${index})`;
        }
        const config = vlessConfig(`${slugOf(profile.name)}.example.com`);
        demoProfiles.push({ name: profileName, path: `profiles/${slugOf(profileName)}.ordn`, group: "local", outbound: profileLabel(config), config });
        if (deleteSource && source.delete_source_supported) deletedFiles.push(`${source.path}/${slugOf(profile.name)}.conf`);
        return { source_profile_id: profile.id, source_name: profile.name, status: "imported", profile_name: profileName, detail: "Imported into the local group in the simulated preview." };
      });
      return {
        source_id: source.id, profiles, deleted_files: deletedFiles,
        notes: ["Simulated import completed in the preview."],
      };
    }

    if (method === "GET" && path === "/v1/routes/trace") {
      return routeTrace(str(query.get("target")), str(query.get("network"), "tcp"), Number(query.get("port")) || 443);
    }
    if (method === "GET" && path === "/v1/dns") return dns;
    if (method === "POST" && path === "/v1/dns/flush") {
      const entries_dropped = dns.cache_entries;
      dns.cache_entries = 0;
      return { entries_dropped };
    }
    if (method === "POST" && path === "/v1/dns/probe") {
      return {
        probes: [
          { provider: "demo-doh", label: "Demo DoH Resolver", protocol: "doh", endpoint: "https://resolver.example/dns-query", status: "reachable", latency_ms: 18, detail: "" },
          { provider: "demo-dot", label: "Demo DoT Resolver", protocol: "dot", endpoint: "tls://resolver.example:853", status: "reachable", latency_ms: 24, detail: "" },
          { provider: "backup-doh", label: "Backup DoH Resolver", protocol: "doh", endpoint: "https://backup.example/dns-query", status: "unreachable", latency_ms: null, detail: "Handshake timed out in the simulated preview." },
        ],
      };
    }
    if (method === "POST" && path === "/v1/dns/preferences") return applyDnsPreferences(request);
    if (method === "POST" && path === "/v1/dns/query") {
      return dnsQueryResponse(str(request.name, "check.example"), str(request.qtype, "A"));
    }

    if (method === "POST" && path === "/v1/logs/clear") {
      const entries_cleared = logEntries.length;
      logEntries.length = 0;
      return { entries_cleared };
    }
    if (method === "POST" && path === "/v1/routing/logs/clear") {
      const entries_cleared = routingLogEntries.length;
      routingLogEntries.length = 0;
      return { entries_cleared };
    }
    if (method === "POST" && path === "/v1/events/clear") {
      const entries_cleared = eventEntries.length;
      eventEntries.length = 0;
      return { entries_cleared };
    }

    if (method === "GET" && path === "/v1/connections") return connectionsResponse();
    if (method === "GET" && path === "/v1/traffic") {
      return {
        at: Date.now() / 1000, bytes_up: status.bytes_up, bytes_down: status.bytes_down,
        session_bytes_up: status.bytes_up, session_bytes_down: status.bytes_down,
        active_connections: status.active_connections ?? 0,
      };
    }
    if (method === "GET" && path === "/v1/traffic/usage") return trafficUsage();
    if (method === "GET" && path === "/v1/routes/balancers") return balancerStatus();

    if (method === "GET" && path === "/v1/recovery") return { report: recoveryReport };
    if (method === "POST" && (path === "/v1/recovery/preflight" || path === "/v1/recovery/diagnose")) {
      const report: PreflightReport = {
        platform: "macos",
        mode: settings.connection.mode,
        status: recoveryReport.pending_confirmations?.length ? "needs_confirmation" : "ready",
        findings: recoveryReport.findings,
        alternatives: ["system-proxy", "local-proxy"],
      };
      return report;
    }
    if (method === "POST" && path === "/v1/recovery/confirm") {
      const token = str(request.token);
      const pending = recoveryReport.pending_confirmations?.find((finding) => finding.confirmation_token === token);
      if (!pending) throw { code: "ENOENT", message: "This confirmation is no longer pending in the simulated preview.", hint: null, exit: 1, kind: "api" };
      const now = Math.floor(Date.now() / 1000);
      recoveryReport = {
        ...recoveryReport,
        outcome: "recovered",
        finished_at: now,
        pending_confirmations: [],
        summary: "Confirmed repair applied; the connection was restored.",
        actions: [
          ...(recoveryReport.actions ?? []),
          { scenario: pending.scenario, action: "Closed Demo Proxy Tool", status: "applied", detail: "Demo Proxy Tool closed and UDP port 53 was released.", at: now },
        ],
      };
      if (recoveryFlow === "awaiting") recoveryFlow = "confirmed";
      if (status.recovery) {
        status.recovery = { ...status.recovery, outcome: "recovered", pending_confirmations: 0, summary: recoveryReport.summary };
      }
      return recoveryReport;
    }

    if (path === "/v1/gaming") {
      if (method === "GET") return gaming;
      if (method === "PUT") {
        const next = request;
        if (typeof next.enabled === "boolean") gaming = { ...gaming, enabled: next.enabled };
        if (typeof next.profile === "string") gaming = { ...gaming, profile: next.profile as GamingStatus["profile"] };
        if (typeof next.pause_updates === "boolean") gaming = { ...gaming, update_seconds: next.pause_updates ? 900 : 0 };
        if (typeof next.load_geo === "string") {
          const loaded = gaming.geo_loaded ?? [];
          if (!loaded.includes(next.load_geo)) gaming = { ...gaming, geo_loaded: [...loaded, next.load_geo], geo_loading: null };
        }
        if (next.traffic_priority && typeof next.traffic_priority === "object") {
          const current = gaming.traffic_priority ?? { downloads: true, downloads_over_apps: false, video: true, media: true };
          const patch = bodyOf(next.traffic_priority);
          const merged = {
            downloads: bool(patch.downloads, current.downloads),
            downloads_over_apps: bool(patch.downloads_over_apps, current.downloads_over_apps),
            video: bool(patch.video, current.video),
            media: bool(patch.media, current.media),
          };
          if (!merged.downloads) merged.downloads_over_apps = false;
          gaming = { ...gaming, traffic_priority: merged };
        }
        if (next.download && typeof next.download === "object") {
          const action = str(bodyOf(next.download).action);
          const token = str(bodyOf(next.download).token);
          const routes = [...(gaming.downloads ?? [])];
          const index = routes.findIndex((route) => route.token === token);
          if (index >= 0) {
            const route = { ...routes[index] };
            if (action === "compare") {
              Object.assign(route, { tested: true, checking: false, cooldown: false, fresh: true, direct_ms: 48, vpn_ms: 132, recommended: true, direct_status: "200", vpn_status: "200" });
            } else if (action === "direct") {
              Object.assign(route, { outbound: "direct", domain_direct: true, recommended: true });
            } else if (action === "remove") {
              Object.assign(route, { outbound: null, domain_direct: false });
            }
            routes[index] = route;
            gaming = { ...gaming, downloads: routes };
          }
          if (action === "domain_direct" || action === "domain_remove") {
            const domains = (gaming.domain_routes ?? []).map((domain) => domain.token === token ? { ...domain, enabled: action === "domain_direct" } : domain);
            const target = domains.find((domain) => domain.token === token);
            const existing = gaming.optimizer_direct_domains ?? [];
            const nextDomains = action === "domain_direct" && target
              ? [...existing.filter((domain) => domain.host !== target.host), { host: target.host, subdomains: target.subdomains }]
              : existing.filter((domain) => !target || domain.host !== target.host);
            gaming = {
              ...gaming,
              domain_routes: domains,
              optimizer_direct_domains: nextDomains,
              downloads: (gaming.downloads ?? []).map((route) => target && route.host === target.host
                ? { ...route, domain_direct: action === "domain_direct", outbound: action === "domain_direct" ? "direct" : route.outbound === "direct" && route.domain_direct ? null : route.outbound }
                : route),
            };
          }
        }
        if (next.preference && typeof next.preference === "object") {
          const preferencePatch = bodyOf(next.preference);
          const id = str(preferencePatch.id);
          if (id) {
            const saved = {
              id,
              region: str(preferencePatch.region),
              ping_ms: typeof preferencePatch.ping_ms === "number" ? preferencePatch.ping_ms : null,
              priority: bool(preferencePatch.priority),
              always_priority: bool(preferencePatch.always_priority),
            };
            gaming = { ...gaming, preferences: { ...(gaming.preferences ?? {}), [id]: saved } };
          }
        }
        if (next.custom_app && typeof next.custom_app === "object") {
          const action = str(bodyOf(next.custom_app).action);
          const custom = bodyOf(next.custom_app);
          if (action === "remove") {
            const id = str(custom.id);
            gaming = { ...gaming, titles: gaming.titles.filter((title) => title.id !== id) };
          } else if (action === "save") {
            const id = str(custom.id) || `custom:${slugOf(str(custom.name, "demo-app"))}`;
            const title = {
              id, name: str(custom.name, "Demo App"), game: false, service: "", region: "", running: true,
              custom: true, process: str(custom.process, "demo-app"),
              route: (["default", "direct", "vpn", "observe"].includes(str(custom.route)) ? str(custom.route) : "observe") as "default" | "direct" | "vpn" | "observe",
              rules: gaming.titles.find((entry) => entry.id === id)?.rules ?? [],
            };
            gaming = {
              ...gaming,
              titles: gaming.titles.some((entry) => entry.id === id)
                ? gaming.titles.map((entry) => entry.id === id ? { ...entry, ...title } : entry)
                : [...gaming.titles, title],
            };
          } else if (action === "add_rule" || action === "remove_rule") {
            const id = str(custom.id);
            const destination = str(custom.destination).toLowerCase();
            const routeValue = (["default", "direct", "vpn", "observe"].includes(str(custom.route)) ? str(custom.route) : "direct") as "default" | "direct" | "vpn" | "observe";
            gaming = {
              ...gaming,
              titles: gaming.titles.map((title) => {
                if (title.id !== id) return title;
                const rules = (title.rules ?? []).filter((rule) => rule.destination !== destination);
                if (action === "add_rule" && destination) rules.push({ destination, route: routeValue });
                return { ...title, rules };
              }),
            };
          }
        }
        return gaming;
      }
    }

    throw { code: "EUNAVAILABLE", message: "This action is unavailable in the simulated desktop preview.", hint: null, exit: 69, kind: "unavailable" };
  };

  const activateStatus = (profileName: string | null): StatusResponse => {
    const now = Math.floor(Date.now() / 1000);
    return {
      ...status,
      state: "active",
      profile: profileName,
      since: now,
      generation: status.generation + 1,
      reconnect_pending: false,
      profile_switch_guard: false,
      startup_stage: null,
      bytes_up: 2048,
      bytes_down: 16384,
      lifetime_bytes_up: (status.lifetime_bytes_up ?? 0) + 2048,
      lifetime_bytes_down: (status.lifetime_bytes_down ?? 0) + 16384,
      active_connections: 4,
      resolver: "127.0.0.1:5353",
      last_exit_reason: null,
      session_bytes_by_decision: {
        proxy: { up: 1536, down: 12288 }, direct: { up: 512, down: 4096 }, blocked: { up: 0, down: 0 },
      },
      post_quantum: { key_exchange: "hybrid", authentication: "classical", protocol: "vless", downgraded: false, policy: "warn" },
      tls_negotiations: [{ outbound: "proxy", key_exchange: "hybrid", reality_pqv_verified: false }],
    };
  };

  const idleStatus = (): StatusResponse => ({
    ...status,
    state: "idle", profile: null, since: null, bytes_up: 0, bytes_down: 0,
    active_connections: 0, resolver: null,
    reconnect_pending: false, profile_switch_guard: false, startup_stage: null,
    session_bytes_by_decision: { proxy: { up: 0, down: 0 }, direct: { up: 0, down: 0 }, blocked: { up: 0, down: 0 } },
    post_quantum: null, tls_negotiations: [],
  });

  const unavailable = () => {
    throw { code: "EUNAVAILABLE", message: "This action is unavailable in the simulated desktop preview.", kind: "unavailable", exit: 69 };
  };
  const invoke = (command: string, args?: Record<string, unknown>): unknown => {
    switch (command) {
      case "daemon_status": {
        if (previewState === "unavailable") {
          throw { code: "EUNAVAILABLE", message: "The core is unavailable in the simulated preview.", kind: "unavailable", exit: 69 };
        }
        if (recoveryFlow === "confirmed") {
          recoveryFlow = "idle";
          status.state = "active";
          Object.assign(status, activateStatus(recoveryReport.profile ?? demoProfiles[0].name));
          status.recovery = {
            report_id: recoveryReport.id, outcome: "recovered", attempts: 1, pending_confirmations: 0,
            summary: recoveryReport.summary,
          };
          return sampleStatus();
        }
        return sampleStatus();
      }
      case "daemon_up": {
        if (recoveryFlow === "armed") {
          recoveryFlow = "awaiting";
          Object.assign(status, {
            ...status,
            state: "error",
            profile: typeof args?.profile === "string" && args.profile ? args.profile : status.profile ?? demoProfiles[0].name,
            since: null, bytes_up: 0, bytes_down: 0, active_connections: 0, resolver: null,
            last_exit_reason: "Port 53 is held by Demo Proxy Tool",
            reconnect_pending: false,
            recovery: {
              report_id: recoveryReport.id, outcome: "needs_confirmation", attempts: 1,
              pending_confirmations: recoveryReport.pending_confirmations?.length ?? 1,
              summary: recoveryReport.summary,
            },
          });
          return status;
        }
        lastTrafficTick = Date.now();
        const requested = typeof args?.profile === "string" && args.profile ? args.profile : null;
        const activeProfile = requested ?? (settings.connection.mode === "optimizer" ? null : demoProfiles[0]?.name ?? null);
        Object.assign(status, activateStatus(activeProfile));
        return status;
      }
      case "daemon_down":
        recoveryFlow = "idle";
        Object.assign(status, idleStatus());
        return status;
      case "daemon_recover":
        recoveryFlow = "armed";
        recoveryReport = freshRecoveryReport();
        Object.assign(status, idleStatus());
        return status;
      case "connection_notifications": {
        if (!previewNotice || previewNoticeSent) return [];
        previewNoticeSent = true;
        return ["Connected to Demo Harbor through the simulated preview."];
      }
      case "daemon_events": return [...eventEntries];
      case "daemon_logs": return [...logEntries];
      case "daemon_routing_logs": return [...routingLogEntries];
      case "core_install_status": return installedCore();
      case "core_install_core": {
        coreInstalledFlag = true;
        return installedCore();
      }
      case "core_uninstall_core": {
        coreInstalledFlag = false;
        return installedCore();
      }
      case "core_configure_path":
      case "core_remove_path": {
        const targetId = typeof args?.shell === "string" ? args.shell : "";
        const target = pathTargets.find((entry) => entry.id === targetId);
        if (target) {
          target.configured = command === "core_configure_path";
          target.can_remove = command === "core_configure_path";
        }
        return installedCore();
      }
      case "core_update_status": return coreUpdate;
      case "core_update_apply": {
        const wasConnected = status.state === "active";
        const updated = coreUpdate.update_available;
        if (updated) {
          coreUpdate = {
            ...coreUpdate,
            running_version: coreUpdate.bundled_version,
            installed_version: coreUpdate.bundled_version,
            running_bytes: coreUpdate.bundled_bytes,
            installed_bytes: coreUpdate.bundled_bytes,
            running_core_stale: false,
            installed_core_stale: false,
            update_available: false,
            core_running: wasConnected,
            detail: "The running core matches the bundled demo core.",
          };
        }
        return {
          updated, live_updated: updated && wasConnected, was_connected: wasConnected,
          reconnected: wasConnected, installed_core_updated: updated, reconnect_error: null,
        };
      }
      case "native_extension_status": return { code: 0, state: "activated", message: "Simulated system extension is ready." };
      case "native_extension_activate": return { code: 0, state: "activated", message: "Simulated system extension is ready." };
      case "native_extension_deactivate": return { code: 0, state: "idle", message: "Simulated system extension is inactive." };
      case "windows_helper_status": return { state: "running", message: "Simulated Windows helper is ready." };
      case "windows_helper_install":
      case "windows_helper_start": return "Simulated Windows helper is running.";
      case "native_signing_identities": return apiCredentials.identities;
      case "native_signing_setup": return apiCredentials.setup;
      case "native_pick_provisioning_profile": {
        const prompt = typeof args?.prompt === "string" ? args.prompt : "";
        return prompt.toLowerCase().includes("extension")
          ? "Ordonnanz Demo Tunnel.mobileprovision"
          : "Ordonnanz Demo App.mobileprovision";
      }
      case "native_sign_and_relaunch": return { message: "Simulated signature verified. The app would relaunch now." };
      case "native_choose_widget_icon": return true;
      case "native_remove_scoped_ipv6_route": {
        if (typeof args?.interface === "string" && typeof args?.gateway === "string") {
          scopedRouteRemoved = { interface: args.interface, gateway: args.gateway };
        }
        return undefined;
      }
      case "native_install_tun_helper": return "Simulated TUN helper installed and ready.";
      case "save_log_export": {
        const scope = typeof args?.scope === "string" ? args.scope : "logs";
        const format = typeof args?.format === "string" ? args.format : "txt";
        const prefix = scope === "diagnostics" ? "ordonnanz-diagnostics-demo" : `ordonnanz-${scope}-demo`;
        return `/Downloads/${prefix}.${format}`;
      }
      case "open_documentation":
      case "native_open_system_settings":
      case "native_open_local_network_settings":
      case "native_request_local_network_permission":
      case "native_open_signing_target":
      case "native_profile_install":
      case "native_profile_remove":
      case "set_window_behavior":
      case "register_quit_tip":
      case "confirm_quit":
      case "hide_to_tray":
        return undefined;
      case "previous_mac_version": return false;
      case "check_for_update": return { status: "disabled" };
      case "bridge_execute": {
        const request = args?.command as BridgeCommand | undefined;
        if (request?.command !== "daemon") return unavailable();
        return { kind: "daemon", data: handleDaemon(request.method, request.path, request.body) };
      }
      default: return unavailable();
    }
  };
  window.__TAURI_INTERNALS__ = {
    async invoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
      return invoke(command, args) as T;
    },
  };
})();
