import type { components } from "../../shared/api";
import {
  daemonDown,
  daemonRecover,
  daemonEvents,
  daemonLogs,
  daemonRequest,
  daemonRoutingLogs,
  daemonStatus,
  daemonUp,
} from "./bridge/client";
import type {
  PreflightReport,
  ProfileView,
  RecoveryReport,
  RecoveryStatusResponse,
} from "./bridge/types";

export interface AppearanceSettings {
  theme_pack: string;
  appearance: string;
  accent: string;
  density: string;
  motion: string;
  transparency: boolean;
  font_size: number;
  font_family: string;
  profile_columns?: string[];
}
export interface LocaleSettings { language: string; direction: string; }
export interface WindowSettings {
  dock_visibility?: "always" | "when_visible" | "never";
  close_to_tray: boolean; start_minimized: boolean; keep_core_running_in_background: boolean;
  auto_reconnect: boolean; tray_actions: string[];
}
export interface TunPriority {
  order:
    | "playback_upload_download" | "playback_download_upload"
    | "upload_playback_download" | "upload_download_playback"
    | "download_playback_upload" | "download_upload_playback";
  strength: "strong" | "moderate" | "equal";
  normal_interval: 1 | 2 | 4;
}
export interface ConnectionSettings {
  mode: string; proxy_port: number; allow_lan: boolean; mtu: number; ipv6_policy: string;
  allow_insecure_tls: boolean; max_connections: number;
  tun_tcp_buffer_kib?: number;
  tun_tcp_queue_chunks?: number;
  tun_poll_interval_ms?: number;
  tun_adaptive_jitter?: boolean;
  tun_stream_buffer_mib?: number;
  tun_priority?: TunPriority;
  macos_tun_dns_timeout_secs?: number;
  linux_networkmanager_connectivity_workaround: boolean;
  windows_bypass_prefixes?: string[];
  strict_route?: boolean;
  reconnect_on_network_change?: boolean;
  auto_recovery?: boolean;
  kill_switch?: boolean;
  private_direct?: boolean;
}
export interface TestingSettings {
  url: string; timeout_secs: number; concurrency: number; service_checks: string[];
}
export interface SubscriptionSettings { interval_secs: number; hwid: string; custom_params: Record<string, string>; }
export interface LoggingSettings { level: string; hide_lines: string; max_lines: number; }
export interface IntegrationsSettings { api_port: number; api_path: string; remote_bind: boolean; }
export interface UpdatesSettings { auto_check: boolean; channel: string; }
export interface NativeSurfacesSettings {
  target_profile: string; allow_actions: boolean; show_profile_name: boolean; refresh_minutes: number;
  widget_icon: string;
}
export interface ShortcutsSettings {
  enabled: boolean;
  show_hints: boolean;
  vim_keys: boolean;
  bindings: Record<string, string>;
}
export type PostQuantumPolicy = components["schemas"]["PostQuantumPolicy"];
export type SecuritySettings = components["schemas"]["SecuritySettings"];
export interface SettingsDocument {
  schema_version: number;
  appearance: AppearanceSettings;
  locale: LocaleSettings;
  window: WindowSettings;
  connection: ConnectionSettings;
  testing: TestingSettings;
  subscriptions: SubscriptionSettings;
  logging: LoggingSettings;
  integrations: IntegrationsSettings;
  updates: UpdatesSettings;
  native_surfaces: NativeSurfacesSettings;
  shortcuts: ShortcutsSettings;
  security?: SecuritySettings;
}
export interface CapabilityView { key: string; supported: boolean; detail: string; }
export interface SettingsResponse { settings: SettingsDocument; capabilities: CapabilityView[]; }
export interface SettingsBackup {
  schema_version: number; exported_at: number | null; settings: SettingsDocument; sections?: string[];
  include_secrets?: boolean;
}
export interface EncryptedSettingsBackup {
  schema_version: 2; exported_at: number | null; format: string; algorithm: string;
  kdf: string; kdf_iterations: number; salt: string; nonce: string; ciphertext: string;
}
export type SettingsBackupDocument = SettingsBackup | EncryptedSettingsBackup;
export interface SettingsBackupRequest { sections?: string[]; passphrase?: string; include_secrets?: boolean; }
export interface SettingsRestoreRequest { backup: SettingsBackupDocument; passphrase?: string; }
export interface StorageLocationView {
  category: string; label: string; path: string; bytes: number; files: number;
  exists: boolean; note?: string | null;
}
export interface StorageFileView {
  category: string; name: string; path: string; bytes: number; modified_at: number | null;
}
export interface StorageMonitoringView {
  profiles_dir: string; state_dir: string; total_bytes: number; config_bytes: number;
  config_files: number; locations: StorageLocationView[]; files: StorageFileView[];
}
export interface ComponentProcessView {
  pid: number; ppid: number; name: string; role: string; executable: string;
  executable_bytes: number | null; state: string; cpu_percent: number;
  memory_bytes: number; virtual_memory_bytes: number | null;
  disk_read_bytes: number | null; disk_write_bytes: number | null;
  gpu_percent: number | null; uptime_secs: number | null; notes: string[];
}
export interface GpuMonitoringView {
  name: string; utilization_percent: number | null; memory_used_bytes: number | null;
  memory_total_bytes: number | null; source: string;
}
export interface SystemMonitoringResponse {
  platform: string; hostname: string; generated_at: number; storage: StorageMonitoringView;
  processes: ComponentProcessView[]; gpus: GpuMonitoringView[];
  total_cpu_percent: number; total_memory_bytes: number; notes: string[];
}

export interface SubscriptionFilters { include: string[]; exclude: string[]; protocols: string[]; }
export interface SubscriptionView {
  name: string; url_hash: string; interval_secs: number; enabled: boolean; allow_private: boolean;
  filters: SubscriptionFilters; status: string; last_checked_at: number | null; last_revision: number;
  profile_count: number; profile_ids: string[]; last_error: string | null;
}
export interface SubscriptionListResponse { subscriptions: SubscriptionView[]; }
export interface SubscriptionUpdateResponse {
  subscription: SubscriptionView; changed: boolean; added: string[]; updated: string[]; removed: string[]; unchanged: string[];
}
export interface ProfileGroupView { name: string; count: number; active: boolean; subscription_managed?: boolean; }
export interface ProfileGroupsResponse { groups: ProfileGroupView[]; }
export interface LossView { severity: string; pointer: string; reason: string; }
export interface DiagnosticView { code: string; severity: string; pointer: string; message: string; detail?: string | null; }
export interface ImportResponse {
  valid: boolean; name?: string | null; path?: string | null; tag?: string | null;
  diagnostics: DiagnosticView[]; losses: LossView[];
}
export interface ProfileLinkPreview { name: string; source: string; losses: LossView[]; }
export interface CheckResponse { valid: boolean; diagnostics: DiagnosticView[]; }
export interface ExportResponse { name: string; format: string; content: string; }
export type ProfileTestPath = "direct" | "vpn";
export interface TestRequest {
  profile?: string; kind: string; url?: string | null; timeout_secs?: number | null; services?: string[];
  network_path?: ProfileTestPath;
}
export interface ServiceResultView { name: string; status: string; detail: string; }
export interface TestResultView {
  reused_connection?: boolean;
  connect_ms?: number | null; tls_ms?: number | null; response_ms?: number | null;
  latency_ms: number | null; status_code: number | null; exit_ip: string | null;
  download_bps: number | null; upload_bps: number | null; service_results: ServiceResultView[]; detail: string;
}
export interface TestJobView {
  id: number; kind: string; status: string; created_at: number; started_at: number | null;
  finished_at: number | null; result: TestResultView | null; error: string | null;
}
export interface TestListResponse { jobs: TestJobView[]; concurrency: number; }
export interface ProxyStatusResponse {
  running: boolean; mode: string; bind: string | null; port: number | null; protocols: string[]; detail: string;
}
export interface NetworkAddressView {
  family: string; address: string; prefix_len?: number | null; scope?: string | null;
}
export interface NetworkInterfaceView {
  name: string; description?: string | null; kind: string; up: boolean;
  mac_address?: string | null; mtu?: number | null; addresses: NetworkAddressView[];
}
export interface NetworkRouteView {
  family: string; destination: string; gateway?: string | null; interface?: string | null;
  metric?: number | null; flags: string[];
}
export interface NetworkDnsView { servers: string[]; search_domains: string[]; source: string; }
export interface NetworkProxyView {
  http_proxy?: string | null; https_proxy?: string | null; socks_proxy?: string | null;
  auto_config_url?: string | null; bypass: string[]; source: string;
}
export interface DetectedAppView {
  id: string; name: string; kind: string; running: boolean; pids: number[]; ports: number[];
  path?: string | null; sources: string[]; evidence: string[];
}
export interface NetworkConflictView {
  code: string; severity: string; app_id?: string | null; app_name?: string | null;
  detail?: string | null; summary: string;
}
export interface OrphanFindingView {
  kind: string; target: string; pid?: number | null; detail?: string | null;
  status: string; owner?: string | null; reason: string;
}
export interface ImportSourceProfileView {
  id: string; name: string; kind: string; importable: boolean; detail: string;
}
export interface ImportSourceView {
  id: string; name: string; path: string; profiles: ImportSourceProfileView[];
  delete_source_supported: boolean; delete_source_note?: string | null;
}
export interface ImportSourcesResponse { sources: ImportSourceView[]; notes: string[]; }
export interface ImportFromClientRequest { source_id: string; profile_ids: string[]; delete_source: boolean; }
export interface ImportedClientProfileView {
  source_profile_id: string; source_name: string; status: string;
  profile_name?: string | null; detail: string;
}
export interface ImportFromClientResponse {
  source_id: string; profiles: ImportedClientProfileView[]; deleted_files: string[]; notes: string[];
}
export interface OrphanCleanupAction {
  kind: string; target: string; result: "stop_requested" | "cleared" | "skipped" | "failed"; detail: string;
}
export interface NetworkMapResponse {
  platform: string; hostname: string; generated_at: number;
  default_routes: NetworkRouteView[]; interfaces: NetworkInterfaceView[];
  routes: NetworkRouteView[]; dns: NetworkDnsView; proxy: NetworkProxyView;
  detected_apps: DetectedAppView[]; conflicts: NetworkConflictView[];
  orphans: OrphanFindingView[]; notes: string[];
}
export type BalancerHealth = "unmonitored" | "pending" | "stale" | "healthy" | "unreachable";
export type BalancerStrategy = "random" | "round_robin" | "least_ping" | "least_load" | "failover";
export type BalancerSelection =
  | { outcome: "member" | "fallback"; outbound: string }
  | { outcome: "unavailable" };
export interface BalancerStatusResponse {
  generation: number | null;
  groups: Array<{
    tag: string; strategy: BalancerStrategy; members: string[]; fallback: string | null;
    last_selection?: BalancerSelection;
  }>;
  outbounds: Array<{
    tag: string; health: BalancerHealth; age_ms: number | null; latency_ms: number | null;
    samples: number | null; failures: number | null;
  }>;
}
export interface BypassPresetView {
  id: string; name: string; description: string; source_url: string;
}
export interface BypassCatalogResponse { presets: BypassPresetView[]; formats: string[]; }
export interface BypassRuleSetView {
  tag: string; source: string; domains: number; suffixes: number; keywords: number; cidrs: number;
}
export interface BypassResolveRequest {
  preset?: string; source?: string; base_config?: unknown; apply?: boolean; allow_private?: boolean;
}
export interface BypassResolveResponse {
  name: string; source_label: string; config: unknown; rule_count: number; rule_set_count: number;
  rule_sets: BypassRuleSetView[]; skipped_rules: number; valid: boolean; applied: boolean;
  generation: number; diagnostics: DiagnosticView[];
}
export interface RoutingConfigResponse {
  config?: unknown | null;
  generation: number;
}
export interface BypassJobView {
  id: number; status: string; stage: string; message: string; progress: number;
  downloaded_files: number; downloaded_bytes: number;
  result?: BypassResolveResponse | null; error?: string | null;
  started_at: number; finished_at?: number | null;
}
export interface DnsResolverOptionView {
  id: string; label: string; scope: string; address: string; protocol: string;
  available: boolean; note?: string | null;
}
export interface DnsRuleView { server: string; domain_suffix: string[]; domain_keyword: string[]; }
export interface DnsPreferencesRequest { remote?: string; local?: string; }
export interface DnsStatusResponse {
  mode: string; servers: Array<{ tag: string; address: string; path: string }>; final_server: string | null;
  cache_entries: number; generation: number;
  udp_dns_available: boolean; encrypted_dns_fallback: boolean;
  // A background core can outlive an app update and omit resolver preferences.
  remote_preference?: string; local_preference?: string;
  resolver_options?: DnsResolverOptionView[];
  local_server?: string | null; remote_server?: string | null;
  rules?: DnsRuleView[];
}
export interface DnsEndpointProbeView {
  provider: string; label: string; protocol: string; endpoint: string;
  status: string; latency_ms: number | null; detail: string;
}
export interface DnsProbeResponse { probes: DnsEndpointProbeView[]; }
export interface DnsQueryResponse {
  name: string; qtype: string; status: string; answers: string[]; source: string | null;
  server: string | null; detail: string | null; cache_entries: number;
  route_outbound: string | null; route_rule: number | null; route_stage: string | null;
  resolver_address: string | null; resolver_path: string | null; latency_ms: number;
}
export interface RouteTraceMatchView { rule: number; outbound: string; stage: string; result: string; }
export interface RouteTraceResponse {
  target: string; network: string; port: number; generation: number; matches: RouteTraceMatchView[];
  outbound: string; rule: number | null; stage: string; final_answer: boolean; candidates: number; rules_checked: number;
  balancer?: { tag: string; last_selection?: BalancerSelection };
}
export interface OutboundTestRequest {
  server: string; port: number; timeout_secs?: number | null;
}
export interface OutboundTestResponse {
  server: string; port: number; status: string; latency_ms?: number | null; detail: string;
}
export type FlowDecision = "pending" | "direct" | "proxy" | "block" | "unknown";
export type FlowAttribution = "resolved" | "pending" | "unknown" | "unsupported";
export type FlowIngress = "tun" | "local_proxy";
export type FlowState = "active" | "closed";
export interface FlowAppView {
  name: string; executable_path?: string | null; bundle_id?: string | null; pid?: number | null;
}
export interface ConnectionView {
  id: number; transport: string; source: string; destination: string; outbound: string;
  rule: number | null; bytes_up: number; bytes_down: number; started_at: number;
  decision?: FlowDecision; app?: FlowAppView | null; attribution?: FlowAttribution;
  domain?: string | null; ingress?: FlowIngress | null; stage?: string | null;
  state?: FlowState; closed_at?: number | null; close_reason?: string | null;
}
export interface FlowDecisionCounts { direct: number; proxy: number; blocked: number; pending: number; unknown: number; }
export interface FlowByteTotals { up: number; down: number; }
export interface FlowSessionBytes {
  direct: FlowByteTotals; proxy: FlowByteTotals; blocked: FlowByteTotals; unknown?: FlowByteTotals;
}
export interface ConnectionsSummary {
  active: FlowDecisionCounts; session: FlowDecisionCounts; session_bytes: FlowSessionBytes;
}
export interface AppUsageView {
  app?: FlowAppView | null; attribution: FlowAttribution;
  active_flows: number; session_flows: number; bytes_up: number; bytes_down: number;
}
export interface ConnectionsResponse {
  connections: ConnectionView[]; total: number; generation: number;
  recent?: ConnectionView[]; summary?: ConnectionsSummary; apps?: AppUsageView[];
}
export interface TrafficSnapshot {
  at: number; bytes_up: number; bytes_down: number;
  session_bytes_up?: number; session_bytes_down?: number;
  active_connections: number;
}
export interface TrafficProfileUsage { profile: string; bytes_up: number; bytes_down: number; }
export interface TrafficMonthUsage {
  month: string; bytes_up: number; bytes_down: number; profiles: TrafficProfileUsage[];
}
export interface TrafficUsageResponse {
  active_profile: string | null;
  session_bytes_up: number; session_bytes_down: number;
  lifetime_bytes_up: number; lifetime_bytes_down: number;
  current_month: string;
  profiles: TrafficProfileUsage[];
  months: TrafficMonthUsage[];
}
export interface LogEntry { at: number; level: string; message: string; }
export interface RoutingLogEntry { at: number; level: string; category: string; message: string; }
export interface EventEntry { at: number; kind: string; detail: string; }
export interface LogClearResponse { entries_cleared: number; }

const enc = (value: string) => encodeURIComponent(value);

export const profilesApi = {
  list: () => daemonRequest<ProfileView[]>("GET", "/v1/profiles"),
  groups: () => daemonRequest<ProfileGroupsResponse>("GET", "/v1/profiles/groups"),
  createGroup: (name: string) =>
    daemonRequest<ProfileGroupsResponse>("POST", "/v1/profiles/groups", { name }),
  assignGroup: (profile: string, name: string) =>
    daemonRequest<ProfileView>("POST", `/v1/profiles/${enc(profile)}/group`, { name }),
  import: (source: string, name?: string, group?: string) =>
    daemonRequest<ImportResponse>("POST", "/v1/profiles/import", {
      source, ...(name ? { name } : {}), ...(group ? { group } : {}),
    }),
  previewLink: (source: string) => daemonRequest<ProfileLinkPreview>("POST", "/v1/profiles/preview-link", { source }),
  remove: (name: string) => daemonRequest<{ deleted: boolean }>("DELETE", `/v1/profiles/${enc(name)}`),
  check: (source: string) => daemonRequest<CheckResponse>("POST", "/v1/profiles/check", { source }),
  update: (name: string, source: string) =>
    daemonRequest<ImportResponse>("PUT", `/v1/profiles/${enc(name)}`, { source }),
  format: (source: string) =>
    daemonRequest<{ formatted: string; changed: boolean }>("POST", "/v1/profiles/format", { source }),
  export: (name: string, format: "link" | "config") =>
    daemonRequest<ExportResponse>("GET", `/v1/profiles/${enc(name)}/export?format=${format}`),
};

export const settingsApi = {
  get: () => daemonRequest<SettingsResponse>("GET", "/v1/settings"),
  update: (settings: SettingsDocument) => daemonRequest<SettingsResponse>("PUT", "/v1/settings", settings),
  updateSecurityTip: (id: string, dismissed: boolean) =>
    daemonRequest<SettingsResponse>("PUT", "/v1/settings/security/tip", { id, dismissed }),
  reset: () => daemonRequest<SettingsResponse>("POST", "/v1/settings/reset"),
  backup: () => daemonRequest<SettingsBackup>("GET", "/v1/settings/backup"),
  exportDocument: (request: SettingsBackupRequest) =>
    daemonRequest<SettingsBackupDocument>("POST", "/v1/settings/backup", request),
  restore: (backup: SettingsBackup) => daemonRequest<SettingsResponse>("POST", "/v1/settings/restore", backup),
  restoreDocument: (request: SettingsRestoreRequest) =>
    daemonRequest<SettingsResponse>("POST", "/v1/settings/restore", request),
  capabilities: () => daemonRequest<{ capabilities: CapabilityView[] }>("GET", "/v1/settings/capabilities"),
};

export const subscriptionsApi = {
  list: () => daemonRequest<SubscriptionListResponse>("GET", "/v1/subscriptions"),
  create: (request: {
    name: string; url: string; interval_secs?: number; enabled?: boolean;
    allow_private?: boolean; filters?: SubscriptionFilters;
  }) => daemonRequest<SubscriptionView>("POST", "/v1/subscriptions", request),
  update: (name: string, request: Record<string, unknown>) =>
    daemonRequest<SubscriptionView>("PUT", `/v1/subscriptions/${enc(name)}`, request),
  remove: (name: string) =>
    daemonRequest<SubscriptionListResponse>("DELETE", `/v1/subscriptions/${enc(name)}`),
  updateNow: (name: string) =>
    daemonRequest<SubscriptionUpdateResponse>("POST", `/v1/subscriptions/${enc(name)}/update`, {}),
  cancel: (name: string) =>
    daemonRequest<{ cancelled: boolean }>("POST", `/v1/subscriptions/${enc(name)}/cancel`, {}),
  revealUrl: (name: string) =>
    daemonRequest<{ name: string; url: string }>("POST", `/v1/subscriptions/${enc(name)}/reveal`, {}),
};

export const testingApi = {
  list: () => daemonRequest<TestListResponse>("GET", "/v1/tests"),
  create: (request: TestRequest) => daemonRequest<TestJobView>("POST", "/v1/tests", request),
  get: (id: number) => daemonRequest<TestJobView>("GET", `/v1/tests/${id}`),
  cancel: (id: number) => daemonRequest<TestJobView>("POST", `/v1/tests/${id}/cancel`, {}),
};

export const statusApi = {
  recover: daemonRecover,
  status: daemonStatus,
  up: (profile?: string | null) => daemonUp(profile),
  down: (force = false) => daemonDown(force),
  proxy: () => daemonRequest<ProxyStatusResponse>("GET", "/v1/proxy"),
  apply: (config: unknown, dry_run: boolean) =>
    daemonRequest<{ valid: boolean; dry_run: boolean; applied: boolean; generation: number; diagnostics: DiagnosticView[]; diff: string[] }>("POST", "/v1/apply", { config, dry_run }),
};

export const routingApi = {
  currentConfig: () => daemonRequest<RoutingConfigResponse>("GET", "/v1/routing/config"),
  bypassCatalog: () => daemonRequest<BypassCatalogResponse>("GET", "/v1/routing/bypass/catalog"),
  resolveBypass: (request: BypassResolveRequest) =>
    daemonRequest<BypassResolveResponse>("POST", "/v1/routing/bypass", request),
  startBypassJob: (request: BypassResolveRequest) =>
    daemonRequest<BypassJobView>("POST", "/v1/routing/bypass/jobs", request),
  bypassJob: (id: number) =>
    daemonRequest<BypassJobView>("GET", `/v1/routing/bypass/jobs/${id}`),
  testOutbound: (request: OutboundTestRequest) =>
    daemonRequest<OutboundTestResponse>("POST", "/v1/outbounds/test", request),
};

// Share only running snapshots. A refresh after changing network state must start a
// new collection after the current one finishes, even if the current one fails.
const coalesceSnapshot = <T>(collect: () => Promise<T>) => {
  let pending: Promise<T> | undefined;
  const request = (afterPending = false): Promise<T> => {
    if (pending) {
      return afterPending ? pending.then(() => request(), () => request()) : pending;
    }
    pending = collect().finally(() => { pending = undefined; });
    return pending;
  };
  return request;
};

const collectMonitoring = coalesceSnapshot(
  () => daemonRequest<SystemMonitoringResponse>("GET", "/v1/system/monitoring"),
);
const collectNetworkMap = coalesceSnapshot(
  () => daemonRequest<NetworkMapResponse>("GET", "/v1/network/map"),
);

export const systemApi = {
  monitoring: () => collectMonitoring(),
};

export const importApi = {
  sources: () => daemonRequest<ImportSourcesResponse>("GET", "/v1/import/sources"),
  fromClient: (request: ImportFromClientRequest) =>
    daemonRequest<ImportFromClientResponse>("POST", "/v1/import/clients", request),
};

export const networkApi = {
  trace: (target: string, network: string, port: number) =>
    daemonRequest<RouteTraceResponse>("GET", `/v1/routes/trace?target=${enc(target)}&network=${enc(network)}&port=${port}`),
  dnsStatus: () => daemonRequest<DnsStatusResponse>("GET", "/v1/dns"),
  dnsFlush: () => daemonRequest<{ entries_dropped: number }>("POST", "/v1/dns/flush", {}),
  dnsProbe: (timeoutSecs?: number) =>
    daemonRequest<DnsProbeResponse>("POST", "/v1/dns/probe", timeoutSecs === undefined ? {} : { timeout_secs: timeoutSecs }),
  dnsSetPreferences: (request: DnsPreferencesRequest) =>
    daemonRequest<DnsStatusResponse>("POST", "/v1/dns/preferences", request),
  dnsQuery: (name: string, qtype: "A" | "AAAA" = "A") =>
    daemonRequest<DnsQueryResponse>("POST", "/v1/dns/query", { name, qtype }),
  logs: (since?: number) => daemonLogs(false, since ?? null),
  routingLogs: (since?: number) => daemonRoutingLogs(since ?? null),
  events: () => daemonEvents(),
  clearLogs: () => daemonRequest<LogClearResponse>("POST", "/v1/logs/clear", {}),
  clearRoutingLogs: () => daemonRequest<LogClearResponse>("POST", "/v1/routing/logs/clear", {}),
  clearEvents: () => daemonRequest<LogClearResponse>("POST", "/v1/events/clear", {}),
  connections: () => daemonRequest<ConnectionsResponse>("GET", "/v1/connections"),
  traffic: () => daemonRequest<TrafficSnapshot>("GET", "/v1/traffic"),
  trafficUsage: () => daemonRequest<TrafficUsageResponse>("GET", "/v1/traffic/usage"),
  systemMap: () => collectNetworkMap(),
  refreshSystemMap: () => collectNetworkMap(true),
  cleanupOrphans: (targets: OrphanFindingView[]) =>
    daemonRequest<{ actions: OrphanCleanupAction[] }>("POST", "/v1/network/orphans/cleanup", { targets }),
  balancerStatus: () => daemonRequest<BalancerStatusResponse>("GET", "/v1/routes/balancers"),
};

export type OptimizerProfile = "auto" | "balanced" | "gaming" | "developer" | "work" | "streaming" | "custom" | "custom_auto";
export type ActivityGroup = "gaming" | "communication" | "ai" | "development" | "social" | "streaming" | "downloads";
export interface TrafficPrioritySettings {
  downloads: boolean; downloads_over_apps: boolean; video: boolean; media: boolean;
}
export type CustomAppRoute = "default" | "direct" | "vpn" | "observe";
export interface CustomDestinationRule {
  destination: string; route: CustomAppRoute;
}
export interface CustomAppAction {
  action: "save" | "remove" | "add_rule" | "remove_rule";
  id?: string | null; name?: string | null; process?: string | null;
  route?: CustomAppRoute | null; destination?: string | null;
}
export interface ObservedDestination {
  host?: string | null; ip: string; transport: string;
  outbound?: string | null; bytes_up: number; bytes_down: number;
}
export interface GameTitle {
  geo_tags?: string[];
  group?: ActivityGroup;
  media?: boolean;
  download?: boolean;
  native?: boolean;
  custom?: boolean;
  process?: string;
  route?: CustomAppRoute;
  rules?: CustomDestinationRule[];
  publisher?: string | null;
  id: string; name: string; game: boolean; service: string; region: string; running: boolean;
}
export interface GameFlow {
  geo_match?: "geoip" | "geosite" | null;
  source?: "app" | "web";
  focus?: "standard" | "responsive" | "media";
  id: number; title: string; transport: string; destination: string; outbound: string;
  priority: boolean; interactive?: boolean; first_reply_ms: number | null; stage: string | null;
  bytes_up: number; bytes_down: number; region_hint: string | null;
}
export interface GamePreference {
  id: string; region: string; ping_ms: number | null; priority: boolean; always_priority?: boolean;
}
export type DownloadAction = "compare" | "direct" | "remove" | "domain_direct" | "domain_remove";
export interface DomainRoute {
  token: string; title: string; category: string; host: string; subdomains: boolean; enabled: boolean;
}
export interface OptimizerDirectDomainRow {
  host: string; subdomains: boolean;
}
export interface DownloadRoute {
  domain_direct?: boolean;
  category?: string;
  direct_status?: string | null;
  vpn_status?: string | null;
  policy?: "blocked" | "direct" | "rule" | "unavailable" | null;
  token: string; title: string; host: string; address: string;
  checking: boolean; tested: boolean; cooldown: boolean; fresh: boolean;
  vpn_ms: number | null; direct_ms: number | null;
  recommended: boolean; outbound: string | null;
}
export interface GamingStatus {
  geo_loaded?: string[];
  geo_loading?: string | null;
  geo_error?: string | null;
  profile?: OptimizerProfile;
  service_keepalive?: boolean;
  downloads?: DownloadRoute[];
  domain_routes?: DomainRoute[];
  optimizer_direct_domains?: OptimizerDirectDomainRow[];
  session?: string;
  preferences?: Record<string, GamePreference>;
  observed?: Record<string, ObservedDestination[]>;
  traffic_priority?: TrafficPrioritySettings;
  auto_categories?: ActivityGroup[];
  available: boolean; active: boolean; enabled: boolean; measured_groups: boolean; update_seconds: number;
  titles: GameTitle[]; flows: GameFlow[];
}
export const recoveryApi = {
  status: () => daemonRequest<RecoveryStatusResponse>("GET", "/v1/recovery"),
  preflight: () => daemonRequest<PreflightReport>("POST", "/v1/recovery/preflight", {}),
  diagnose: () => daemonRequest<PreflightReport>("POST", "/v1/recovery/diagnose", {}),
  confirm: (token: string, scenario: string) =>
    daemonRequest<RecoveryReport>("POST", "/v1/recovery/confirm", { token, scenario }),
};

export const gamingApi = {
  loadGeo: (enabled: boolean, load_geo: string) =>
    daemonRequest<GamingStatus>("PUT", "/v1/gaming", {enabled, load_geo}),
  preset: (enabled: boolean, profile: OptimizerProfile) =>
    daemonRequest<GamingStatus>("PUT", "/v1/gaming", {enabled, profile}),
  download: (enabled: boolean, token: string, action: DownloadAction) =>
    daemonRequest<GamingStatus>("PUT", "/v1/gaming", {enabled, download: {token, action}}),
  status: () => daemonRequest<GamingStatus>("GET", "/v1/gaming"),
  save: (enabled: boolean, preference: GamePreference) =>
    daemonRequest<GamingStatus>("PUT", "/v1/gaming", {enabled, preference}),
  customApp: (enabled: boolean, custom_app: CustomAppAction) =>
    daemonRequest<GamingStatus>("PUT", "/v1/gaming", {enabled, custom_app}),
  trafficPriority: (enabled: boolean, traffic_priority: TrafficPrioritySettings) =>
    daemonRequest<GamingStatus>("PUT", "/v1/gaming", {enabled, traffic_priority}),
  autoCategories: (enabled: boolean, auto_categories: ActivityGroup[]) =>
    daemonRequest<GamingStatus>("PUT", "/v1/gaming", {enabled, auto_categories}),
  configure: (enabled: boolean, pause_updates?: boolean) =>
    daemonRequest<GamingStatus>("PUT", "/v1/gaming", { enabled, pause_updates }),
};
