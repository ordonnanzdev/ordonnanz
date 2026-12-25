import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProfileView, StatusResponse } from "./bridge/types";
import type { NativeExtensionStatus } from "./bridge/client";
import type { CapabilityView, ProxyStatusResponse } from "./daemonApi";
import {
  ConnectionActionsProvider,
  proxyUsesOsProxy,
  quickConnectionActionView,
  resolveQuickConnect,
} from "./connectionActions";
import { SidebarConnectionPanel } from "./components/SidebarConnection";
import { CoreStatusProvider, createCoreStatusStore } from "./coreStatus";
import { ProfilesDirectoryProvider } from "./profilesDirectory";

const status = (overrides: Partial<StatusResponse> = {}): StatusResponse => ({
  state: "idle",
  profile: null,
  since: null,
  bytes_up: 0,
  bytes_down: 0,
  resolver: null,
  last_exit_reason: null,
  generation: 0,
  ...overrides,
});

const profiles: ProfileView[] = [
  { name: "work", path: "/tmp/work.ordn", group: "local", active: false, valid: true, outbound: "VLESS" },
  { name: "lab", path: "/tmp/lab.ordn", group: "local", active: false, valid: true, outbound: "Trojan" },
  { name: "broken", path: "/tmp/broken.ordn", group: "local", active: false, valid: false },
];

const capabilities: CapabilityView[] = [
  { key: "connection.tun", supported: true, detail: "ready" },
  { key: "connection.system_proxy", supported: true, detail: "ready" },
  { key: "connection.native_vpn", supported: true, detail: "ready" },
];

const proxy = (mode: string): ProxyStatusResponse => ({
  running: true,
  mode,
  bind: "127.0.0.1:2090",
  port: 2090,
  protocols: ["http", "socks5"],
  detail: "listening",
});

const renderQuickPanel = (snapshot: { status: StatusResponse | null; unavailable: boolean }) => {
  const store = createCoreStatusStore(snapshot);
  return renderToStaticMarkup(
    <CoreStatusProvider store={store}>
      <ProfilesDirectoryProvider>
        <ConnectionActionsProvider store={store}>
          <SidebarConnectionPanel present onOpenConnection={() => undefined} />
        </ConnectionActionsProvider>
      </ProfilesDirectoryProvider>
    </CoreStatusProvider>,
  );
};

describe("guarded sidebar connection actions", () => {
  it("maps lifecycle states to connect, disconnect, cancel or fallback navigation", () => {
    const base = {
      profiles,
      profilesLoaded: true,
      busyAction: null,
      confirming: false,
      blocked: false,
    };
    expect(quickConnectionActionView({
      ...base,
      status: null,
      unavailable: false,
    })).toMatchObject({ kind: "open", label: "Open Connection", variant: "secondary", disabled: false });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "active", profile: "work" }),
      unavailable: false,
    })).toMatchObject({ kind: "disconnect", label: "Disconnect", variant: "danger", disabled: false });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "active", profile: "work" }),
      unavailable: false,
      confirming: true,
    })).toMatchObject({ kind: "disconnect", label: "Disconnect", disabled: true });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "starting", profile: "work" }),
      unavailable: false,
    })).toMatchObject({ kind: "cancel", label: "Cancel connection", variant: "danger" });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "starting", profile: "work" }),
      unavailable: false,
      busyAction: "down",
    })).toMatchObject({ kind: "cancel", label: "Cancelling…", disabled: true, loading: true });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "stopping", profile: "work" }),
      unavailable: false,
    })).toMatchObject({ kind: "disconnect", label: "Disconnecting…", disabled: true, loading: true });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "error", reconnect_pending: true, profile: "work" }),
      unavailable: false,
    })).toMatchObject({ kind: "disconnect", label: "Disconnect", variant: "danger" });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "error", reconnect_pending: false }),
      unavailable: false,
    })).toMatchObject({ kind: "connect", label: "Connect", variant: "primary" });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "idle" }),
      unavailable: false,
    })).toMatchObject({ kind: "connect", label: "Connect", variant: "primary" });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "idle" }),
      unavailable: false,
      busyAction: "up",
    })).toMatchObject({ kind: "connect", label: "Connecting…", disabled: true, loading: true });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "active", profile: "work" }),
      unavailable: true,
    })).toMatchObject({ kind: "open", label: "Open Connection" });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "idle", profile_switch_guard: true }),
      unavailable: false,
    })).toMatchObject({ kind: "open", label: "Open Connection" });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "idle" }),
      unavailable: false,
      profiles: [{ ...profiles[2] }],
    })).toMatchObject({ kind: "open", label: "Open Connection" });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "idle" }),
      unavailable: false,
      blocked: true,
    })).toMatchObject({ kind: "open", label: "Open Connection" });
    expect(quickConnectionActionView({
      ...base,
      status: status({ state: "mystery" }),
      unavailable: false,
    })).toMatchObject({ kind: "open", label: "Open Connection" });
  });

  it("selects a validated profile and blocks missing profiles, unsupported modes and native setup", () => {
    const idle = status({ last_profile: "lab" });
    expect(resolveQuickConnect({
      status: idle,
      profiles,
      mode: "tun",
      capabilities,
      nativeStatus: null,
      platform: "linux",
    })).toEqual({ ok: true, profile: "lab", optimizer: false, reason: null });
    expect(resolveQuickConnect({
      status: status({ profile: "work", last_profile: "lab" }),
      profiles,
      mode: "tun",
      capabilities,
      nativeStatus: null,
      platform: "linux",
    })).toMatchObject({ ok: true, profile: "work" });
    expect(resolveQuickConnect({
      status: idle,
      profiles,
      mode: "tun",
      capabilities,
      nativeStatus: null,
      requestedProfile: { name: "work" },
      platform: "linux",
    })).toMatchObject({ ok: true, profile: "work" });
    expect(resolveQuickConnect({
      status: idle,
      profiles,
      mode: "tun",
      capabilities,
      nativeStatus: null,
      requestedProfile: { name: "missing" },
      platform: "linux",
    })).toMatchObject({ ok: true, profile: "lab" });
    expect(resolveQuickConnect({
      status: idle,
      profiles: [profiles[2]],
      mode: "tun",
      capabilities,
      nativeStatus: null,
      platform: "linux",
    })).toMatchObject({ ok: false, reason: expect.stringContaining("No valid profile") });
    expect(resolveQuickConnect({
      status: idle,
      profiles: [profiles[2]],
      mode: "optimizer",
      capabilities,
      nativeStatus: null,
      platform: "linux",
    })).toEqual({ ok: true, profile: null, optimizer: true, reason: null });
    expect(resolveQuickConnect({
      status: idle,
      profiles,
      mode: "system-proxy",
      capabilities: [{ key: "connection.system_proxy", supported: false, detail: "not detected" }],
      nativeStatus: null,
      platform: "linux",
    })).toMatchObject({ ok: false, reason: expect.stringContaining("System proxy") });
    expect(resolveQuickConnect({
      status: idle,
      profiles,
      mode: "native",
      capabilities,
      nativeStatus: null,
      platform: "macos",
    })).toMatchObject({ ok: false, reason: expect.stringContaining("native macOS VPN setup") });
    const ready: NativeExtensionStatus = { code: 0, state: "activated", message: "ready" };
    expect(resolveQuickConnect({
      status: idle,
      profiles,
      mode: "native",
      capabilities,
      nativeStatus: ready,
      platform: "macos",
    })).toMatchObject({ ok: true, profile: "lab" });
    expect(resolveQuickConnect({
      status: idle,
      profiles,
      mode: "native",
      capabilities,
      nativeStatus: null,
      platform: "linux",
    })).toMatchObject({ ok: true, profile: "lab" });
  });

  it("identifies system proxy modes that require the disconnect confirmation", () => {
    expect(proxyUsesOsProxy(proxy("system-proxy"))).toBe(true);
    expect(proxyUsesOsProxy(proxy("tun+system-proxy"))).toBe(true);
    expect(proxyUsesOsProxy(proxy("tun"))).toBe(false);
    expect(proxyUsesOsProxy(proxy("local-proxy"))).toBe(false);
    expect(proxyUsesOsProxy(null)).toBe(false);
  });

  it("renders Connect or Disconnect in the quick panel when the guarded provider is mounted", () => {
    const idle = renderQuickPanel({ status: status({ state: "idle" }), unavailable: false });
    expect(idle).toContain('class="ui-button ui-button--primary ui-button--sm sidebar-connection__action"');
    expect(idle).toContain("<span>Connect</span>");
    const active = renderQuickPanel({
      status: status({ state: "active", profile: "Demo Harbor", bytes_up: 2048, bytes_down: 16384 }),
      unavailable: false,
    });
    expect(active).toContain('class="ui-button ui-button--danger ui-button--sm sidebar-connection__action"');
    expect(active).toContain("<span>Disconnect</span>");
    const starting = renderQuickPanel({
      status: status({ state: "starting", profile: "Demo Harbor" }),
      unavailable: false,
    });
    expect(starting).toContain("<span>Cancel connection</span>");
    const stopping = renderQuickPanel({
      status: status({ state: "stopping", profile: "Demo Harbor" }),
      unavailable: false,
    });
    expect(stopping).toContain("<span>Disconnecting…</span>");
    expect(stopping).toContain("disabled=");
  });
});
