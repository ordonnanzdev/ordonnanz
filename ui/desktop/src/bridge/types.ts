// Shared bridge DTOs matching apps/ordonnanz-desktop/src/bridge.rs and the daemon /v1 API.

import type { components } from "../../../shared/api";
import type { FlowSessionBytes } from "../daemonApi";

export type PostQuantumClass = components["schemas"]["PostQuantumKeyExchange" | "PostQuantumAuthentication"];
export type PostQuantumStatus = components["schemas"]["PostQuantumStatus"];

export interface RecoveryStateView {
  report_id: string;
  outcome: string;
  attempts: number;
  pending_confirmations: number;
  summary: string;
}

export interface PortOwnerView {
  transport: "udp" | "tcp";
  address: string;
  pid: number;
  process_name: string;
  service_name?: string | null;
  app_label?: string | null;
}

export interface RecoveryFinding {
  scenario: string;
  severity: "info" | "warning" | "error";
  evidence: string;
  owner?: PortOwnerView | null;
  risk: "auto_safe" | "needs_confirmation" | "guide_only";
  action: string;
  confirmation_token?: string | null;
}

export interface RecoveryActionRecord {
  scenario: string;
  action: string;
  status: "applied" | "skipped" | "failed" | "awaiting_confirmation";
  detail: string;
  at: number;
}

export interface RecoveryReport {
  id: string;
  trigger: "failed_connect" | "stalled_startup" | "host_unavailable";
  platform: "windows" | "macos" | "linux";
  profile?: string | null;
  started_at: number;
  finished_at?: number | null;
  outcome: "recovered" | "retrying" | "failed" | "needs_confirmation" | "guide_only" | "skipped";
  attempts: number;
  findings: RecoveryFinding[];
  pending_confirmations?: RecoveryFinding[];
  actions?: RecoveryActionRecord[];
  summary: string;
}

export interface RecoveryStatusResponse {
  report?: RecoveryReport | null;
}

export interface HostRecoveryState {
  status: string;
  stage?: string | null;
  attempts?: number;
  summary?: string | null;
  updated_at?: number | null;
}

export interface RecoveryBundle {
  host: HostRecoveryState;
  daemon?: RecoveryReport | null;
}

export interface PreflightReport {
  platform: "windows" | "macos" | "linux";
  mode: string;
  status: "ready" | "fixable" | "needs_confirmation" | "guide_only";
  findings: RecoveryFinding[];
  alternatives?: string[];
}

export interface StatusResponse {
  startup_stage?: string | null;
  reconnect_pending?: boolean | null;
  profile_switch_guard?: boolean | null;
  state: string;
  profile: string | null;
  since: number | null;
  bytes_up: number;
  bytes_down: number;
  session_bytes_by_decision?: FlowSessionBytes | null;
  lifetime_bytes_up?: number;
  lifetime_bytes_down?: number;
  resolver: string | null;
  startup_dns_warning?: components["schemas"]["StartupDnsWarning"] | null;
  last_exit_reason: string | null;
  last_profile?: string | null;
  generation: number;
  active_connections?: number;
  post_quantum?: PostQuantumStatus | null;
  version?: string;
  binary_bytes?: number;
  recovery?: RecoveryStateView | null;
  tls_negotiations?: {
    outbound: string;
    key_exchange: "classical" | "hybrid";
    reality_pqv_verified: boolean;
  }[];
}

export interface DiagnosticView {
  code: string;
  severity: string;
  pointer: string;
  message: string;
  detail?: string | null;
}

export interface ApplyResponse {
  valid: boolean;
  dry_run: boolean;
  applied: boolean;
  generation: number;
  diagnostics: DiagnosticView[];
  diff: string[];
}

export interface ProfileView {
  name: string;
  path: string;
  group: string;
  active: boolean;
  valid: boolean;
  outbound?: string | null;
  error?: string | null;
}

export interface RouteResolveResponse {
  target: string;
  network: string;
  port: number;
  outbound: string;
  rule: number | null;
  stage: string;
  generation: number;
}

export interface DnsServerView {
  tag: string;
  address: string;
  path: string;
}

export interface DnsRuleView {
  server: string;
  domain_suffix: string[];
  domain_keyword: string[];
}

export interface DnsResolverOptionView {
  id: string;
  label: string;
  scope: string;
  address: string;
  protocol: string;
  available: boolean;
  note?: string | null;
}

export interface DnsStatusResponse {
  mode: string;
  servers: DnsServerView[];
  final_server: string | null;
  cache_entries: number;
  generation: number;
  udp_dns_available: boolean;
  encrypted_dns_fallback: boolean;
  remote_preference: string;
  local_preference: string;
  resolver_options: DnsResolverOptionView[];
  local_server: string | null;
  remote_server: string | null;
  rules: DnsRuleView[];
}

export interface DnsPreferencesRequest {
  remote?: string;
  local?: string;
}

export interface DnsQueryResponse {
  name: string;
  qtype: string;
  status: string;
  answers: string[];
  source: string | null;
  server: string | null;
  detail: string | null;
  cache_entries: number;
  route_outbound: string | null;
  route_rule: number | null;
  route_stage: string | null;
  resolver_address: string | null;
  resolver_path: string | null;
  latency_ms: number;
}

export interface DnsEndpointProbeView {
  provider: string;
  label: string;
  protocol: string;
  endpoint: string;
  status: string;
  latency_ms: number | null;
  detail: string;
}

export interface DnsProbeResponse {
  probes: DnsEndpointProbeView[];
}

export interface DnsFlushResponse {
  entries_dropped: number;
}

export interface ProbeResultView {
  name: string;
  ok: boolean;
  detail: string;
}

export interface ProbeResponse {
  timeout_secs: number;
  probes: ProbeResultView[];
}

export interface LogEntry {
  at: number;
  level: string;
  message: string;
}

export interface RoutingLogEntry {
  at: number;
  level: string;
  category: string;
  message: string;
}

export interface EventEntry {
  at: number;
  kind: string;
  detail: string;
}

export interface BridgeError {
  code: string;
  message: string;
  hint?: string | null;
  exit: number;
  kind: "api" | "unavailable" | "protocol" | "timeout" | "cancelled" | string;
}

export type BridgeCommand =
  | { command: "status" }
  | { command: "up"; profile?: string | null }
  | { command: "down"; force?: boolean }
  | { command: "apply"; config: unknown; dry_run?: boolean }
  | { command: "profiles" }
  | { command: "resolve_route"; target: string; network: string; port: number }
  | { command: "dns_status" }
  | { command: "dns_flush" }
  | { command: "probe"; timeout_secs?: number | null }
  | { command: "logs"; follow?: boolean; since?: number | null }
  | { command: "events" }
  | { command: "recovery" }
  | { command: "daemon"; method: string; path: string; body?: unknown };

export type BridgeResponse =
  | { kind: "status"; data: StatusResponse }
  | { kind: "up"; data: StatusResponse }
  | { kind: "down"; data: StatusResponse }
  | { kind: "apply"; data: ApplyResponse }
  | { kind: "profiles"; data: ProfileView[] }
  | { kind: "resolve_route"; data: RouteResolveResponse }
  | { kind: "dns_status"; data: DnsStatusResponse }
  | { kind: "dns_flush"; data: DnsFlushResponse }
  | { kind: "probe"; data: ProbeResponse }
  | { kind: "logs"; data: LogEntry[] }
  | { kind: "events"; data: EventEntry[] }
  | { kind: "recovery"; data: RecoveryBundle }
  | { kind: "daemon"; data: unknown };
