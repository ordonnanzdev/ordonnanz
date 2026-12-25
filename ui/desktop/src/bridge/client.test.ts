import { describe, expect, it } from "vitest";
import { BRIDGE_CONTRACT, checkForUpdate, coreUpdateApply, coreUpdateStatus, daemonRequest, nativeProfileInstall, normalizeBridgeError, installUpdate, saveUpdateInstaller, stageUpdate } from "./client";
import { networkApi, statusApi, systemApi } from "../daemonApi";

describe("desktop bridge client", () => {
  it("uses the same host-owned update feed for automatic and manual checks", async () => {
    const host = globalThis as { window?: unknown };
    const original = host.window;
    const calls: unknown[] = [];
    const release = { status: "available", version: "0.2.0", notes: "Release notes", offer_id: "33".repeat(64) };
    const receipt = { version: release.version, bytes: 42 };
    const filename = "ordonnanz-0.2.0-linux-x86_64.deb";
    host.window = { __TAURI_INTERNALS__: {
      invoke: async (command: string, args: unknown) => {
        calls.push([command, args]);
        if (command === "stage_update") return receipt;
        if (command === "install_update") return undefined;
        if (command === "save_update_installer") return filename;
        return release;
      },
    } };
    try {
      await expect(checkForUpdate(true)).resolves.toEqual(release);
      await expect(checkForUpdate(false)).resolves.toEqual(release);
      await expect(stageUpdate(release.offer_id)).resolves.toEqual(receipt);
      await expect(installUpdate(release.offer_id)).resolves.toBeUndefined();
      await expect(saveUpdateInstaller(release.offer_id)).resolves.toEqual(filename);
      expect(calls).toEqual([
        ["check_for_update", { automatic: true }],
        ["check_for_update", { automatic: false }],
        ["stage_update", { offerId: release.offer_id }],
        ["install_update", { offerId: release.offer_id }],
        ["save_update_installer", { offerId: release.offer_id }],
      ]);
    } finally {
      host.window = original;
    }
  });

  it("checks and applies host core updates through typed commands", async () => {
    const host = globalThis as { window?: unknown };
    const original = host.window;
    const calls: unknown[] = [];
    const status = { update_available: true, can_apply: true, running_version: "0.1.0", bundled_version: "0.2.0" };
    const outcome = { updated: true, live_updated: false, was_connected: false, reconnected: false, installed_core_updated: false, reconnect_error: null };
    host.window = { __TAURI_INTERNALS__: {
      invoke: async (command: string, args?: unknown) => {
        calls.push([command, args]);
        return command === "core_update_apply" ? outcome : status;
      },
    } };
    try {
      await expect(coreUpdateStatus()).resolves.toEqual(status);
      await expect(coreUpdateApply()).resolves.toEqual(outcome);
      expect(calls).toEqual([
        ["core_update_status", undefined],
        ["core_update_apply", undefined],
      ]);
    } finally {
      host.window = original;
    }
  });

  it("uses host status and sends the selected profile with an explicit Wi-Fi policy", async () => {
    const host = globalThis as { window?: unknown };
    const original = host.window;
    const calls: unknown[] = [];
    host.window = { __TAURI_INTERNALS__: {
      invoke: async (command: string, args?: unknown) => {
        calls.push([command, args]);
        return command === "daemon_status" ? { state: "starting" } : undefined;
      },
    } };
    try {
      expect((await statusApi.status()).state).toBe("starting");
      await nativeProfileInstall("home");
      await nativeProfileInstall("work", true);
      expect(calls.slice(1)).toEqual([
        ["native_profile_install", { profile: "home", wifiOnDemand: false }],
        ["native_profile_install", { profile: "work", wifiOnDemand: true }],
      ]);
    } finally {
      host.window = original;
    }
  });

  it("normalizes structured daemon errors and scrubs unrelated fields", () => {
    const normalized = normalizeBridgeError({
      code: "ENOENT",
      message: "profile missing",
      exit: 1,
      kind: "api",
      token: "should-not-pass",
    });
    expect(normalized).toEqual({
      code: "ENOENT",
      message: "profile missing",
      hint: null,
      exit: 1,
      kind: "api",
    });
    expect(Object.keys(normalized)).not.toContain("token");
  });

  it("falls back cleanly for malformed errors", () => {
    expect(normalizeBridgeError(new Error("boom"))).toMatchObject({
      code: "EPROTOCOL",
      message: "boom",
      kind: "protocol",
    });
  });

  it("keeps the committed contract fixture aligned with DTO types", () => {
    expect(BRIDGE_CONTRACT.status.state).toBe("idle");
    expect(BRIDGE_CONTRACT.up.profile).toBe("work");
    expect(BRIDGE_CONTRACT.error.code).toBe("ENOENT");
    expect(BRIDGE_CONTRACT.route.outbound).toBe("proxy");
  });
});

describe("generic daemon bridge request", () => {
  it("shares only overlapping monitoring snapshots and allows a retry after failure", async () => {
    const host = globalThis as { window?: unknown };
    const original = host.window;
    const requests: Array<{ resolve: (value: unknown) => void; reject: (error: Error) => void }> = [];
    host.window = { __TAURI_INTERNALS__: {
      invoke: () => new Promise((resolve, reject) => requests.push({ resolve, reject })),
    } };
    try {
      const polls = Array.from({ length: 10 }, () => systemApi.monitoring());
      expect(requests).toHaveLength(1);
      requests[0].reject(new Error("snapshot timed out"));
      const results = await Promise.allSettled(polls);
      expect(results.every((result) => result.status === "rejected")).toBe(true);

      const retry = systemApi.monitoring();
      expect(requests).toHaveLength(2);
      requests[1].resolve({ kind: "daemon", data: { generated_at: 20 } });
      await expect(retry).resolves.toEqual({ generated_at: 20 });
    } finally {
      host.window = original;
    }
  });

  it("waits for the current network map before collecting the map after cleanup", async () => {
    const host = globalThis as { window?: unknown };
    const original = host.window;
    const requests: Array<(value: unknown) => void> = [];
    host.window = { __TAURI_INTERNALS__: {
      invoke: () => new Promise((resolve) => requests.push(resolve)),
    } };
    try {
      const first = networkApi.systemMap();
      const second = networkApi.systemMap();
      const afterCleanup = networkApi.refreshSystemMap();
      expect(requests).toHaveLength(1);
      requests[0]({ kind: "daemon", data: { generated_at: 10 } });
      await expect(first).resolves.toEqual({ generated_at: 10 });
      await expect(second).resolves.toEqual({ generated_at: 10 });
      expect(requests).toHaveLength(2);
      requests[1]({ kind: "daemon", data: { generated_at: 20 } });
      await expect(afterCleanup).resolves.toEqual({ generated_at: 20 });
    } finally {
      host.window = original;
    }
  });

  it("returns structured unavailable error outside the desktop host and rejects unexpected kinds", async () => {
    await expect(daemonRequest("GET", "/v1/status")).rejects.toMatchObject({ detail: { code: "EUNAVAILABLE" } });
    const original = (globalThis as { window?: unknown }).window;
    (globalThis as { window?: unknown }).window = {
      __TAURI_INTERNALS__: { invoke: async () => ({ kind: "status", data: {} }) },
    };
    await expect(daemonRequest("GET", "/v1/status")).rejects.toMatchObject({ detail: { code: "EPROTOCOL" } });
    (globalThis as { window?: unknown }).window = {
      __TAURI_INTERNALS__: { invoke: async () => ({ kind: "daemon", data: { state: "idle" } }) },
    };
    await expect(daemonRequest<{ state: string }>("GET", "/v1/status")).resolves.toEqual({ state: "idle" });
    (globalThis as { window?: unknown }).window = original;
  });

  it("routes logs, routing logs and events through typed bridge commands", async () => {
    const original = (globalThis as { window?: unknown }).window;
    const calls: Array<{ cmd: string; args?: Record<string, unknown> }> = [];
    (globalThis as { window?: unknown }).window = {
      __TAURI_INTERNALS__: {
        invoke: async (cmd: string, args?: Record<string, unknown>) => {
          calls.push({ cmd, args });
          if (cmd === "daemon_logs") return [{ at: 1, level: "info", message: "ready" }];
          if (cmd === "daemon_routing_logs") return [{ at: 1, level: "info", category: "inbound", message: "inbound ok" }];
          if (cmd === "daemon_events") return [{ at: 1, kind: "up", detail: "ready" }];
          return {};
        },
      },
    };
    await expect(networkApi.logs(0)).resolves.toEqual([{ at: 1, level: "info", message: "ready" }]);
    await expect(networkApi.routingLogs(0)).resolves.toEqual([
      { at: 1, level: "info", category: "inbound", message: "inbound ok" },
    ]);
    await expect(networkApi.events()).resolves.toEqual([{ at: 1, kind: "up", detail: "ready" }]);
    expect(calls).toEqual([
      { cmd: "daemon_logs", args: { follow: false, since: 0 } },
      { cmd: "daemon_routing_logs", args: { since: 0 } },
      { cmd: "daemon_events", args: undefined },
    ]);
    (globalThis as { window?: unknown }).window = original;
  });
});
