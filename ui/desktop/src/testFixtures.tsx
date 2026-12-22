import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { StatusResponse } from "./bridge/types";
import type { SettingsDocument, SettingsResponse, TestListResponse } from "./daemonApi";
import { I18nProvider } from "./i18n";
import { ThemeProvider } from "./theme";

export const idleStatus: StatusResponse = {
  state: "idle",
  profile: null,
  since: null,
  bytes_up: 0,
  bytes_down: 0,
  resolver: null,
  last_exit_reason: null,
  generation: 0,
};

export const baseSettings: SettingsDocument = {
  schema_version: 1,
  appearance: {
    theme_pack: "daylight",
    appearance: "system",
    accent: "gold",
    density: "comfortable",
    motion: "full",
    transparency: false,
    font_size: 14,
    font_family: "system",
  },
  locale: { language: "en", direction: "auto" },
  window: { close_to_tray: true, start_minimized: false, keep_core_running_in_background: false, auto_reconnect: true, tray_actions: ["show", "quit"] },
  connection: {
    mode: "tun",
    proxy_port: 2090,
    allow_lan: false,
    mtu: 1420,
    ipv6_policy: "block",
    allow_insecure_tls: false,
    max_connections: 384,
    tun_tcp_buffer_kib: 64,
    tun_tcp_queue_chunks: 32,
    tun_poll_interval_ms: 10,
    tun_adaptive_jitter: true,
    tun_stream_buffer_mib: 4,
    tun_priority: { order: "playback_upload_download", strength: "strong", normal_interval: 4 },
    macos_tun_dns_timeout_secs: 5,
    linux_networkmanager_connectivity_workaround: false,
  },
  testing: { url: "https://www.gstatic.com/generate_204", timeout_secs: 10, concurrency: 4, service_checks: ["dns"] },
  subscriptions: { interval_secs: 3600, hwid: "", custom_params: {} },
  logging: { level: "info", hide_lines: "", max_lines: 5000 },
  integrations: { api_port: 8787, api_path: "/api", remote_bind: false },
  updates: { auto_check: true, channel: "stable" },
  native_surfaces: { target_profile: "", allow_actions: true, show_profile_name: true, refresh_minutes: 15, widget_icon: "app" },
  shortcuts: { enabled: true, show_hints: true, vim_keys: true, bindings: {} },
};

export const baseSettingsResponse: SettingsResponse = {
  settings: baseSettings,
  capabilities: [
    { key: "connection.system_proxy", supported: false, detail: "Requires macOS networksetup or runtime-detected GNOME/KDE on Linux" },
    { key: "integrations.remote_bind", supported: false, detail: "local-only" },
  ],
};

export const baseTests: TestListResponse = { jobs: [], concurrency: 4 };

export const renderWithProviders = (node: ReactNode): string =>
  renderToStaticMarkup(
    createElement(
      ThemeProvider,
      null,
      createElement(I18nProvider, null, node),
    ),
  );
