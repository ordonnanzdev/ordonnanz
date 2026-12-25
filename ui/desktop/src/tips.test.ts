import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  CONNECTION_MODE_OPTIONS,
  connectionModeCapabilityIssue,
  connectionModeDecision,
  connectionModeLabel,
  connectionModeOptionsForPlatform,
  nativeMacSetupIssue,
  nativeMacSetupReady,
} from "./connectionModes";
import {
  DISMISSED_TIPS_KEY,
  FEATURE_DISCOVERY_TIPS,
  TIP_PAGES,
  dismissTip,
  dismissTipForSession,
  parseDismissedTips,
  readDismissedTips,
  readSessionDismissedTips,
  resetPageTips,
  resetSessionDismissedTips,
  resetTip,
  tipForMode,
  tipPagesForPlatform,
  writeDismissedTips,
  type TipStorage,
} from "./tips";

const LINUX_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36";

beforeAll(() => {
  vi.stubGlobal("navigator", { userAgent: LINUX_USER_AGENT });
});
afterAll(() => {
  vi.unstubAllGlobals();
});
afterEach(() => {
  resetSessionDismissedTips();
});

const memoryStorage = (): TipStorage & { data: Map<string, string> } => {
  const data = new Map<string, string>();
  return {
    data,
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value);
    },
  };
};

describe("connection modes and page tips", () => {
  it("defines the composite modes and reports unavailable capabilities honestly", () => {
    expect(CONNECTION_MODE_OPTIONS.map((option) => option.id)).toEqual([
      "tun",
      "tun+system-proxy",
      "tun+local-proxy",
      "optimizer",
      "native",
      "system-proxy",
      "local-proxy",
    ]);
    expect(connectionModeLabel("tun+system-proxy")).toBe("TUN + system proxy");
    expect(connectionModeLabel("local-proxy")).toBe("Local proxy only");
    expect(connectionModeLabel("optimizer")).toBe("Optimizer only");
    expect(
      connectionModeCapabilityIssue("optimizer", [
        { key: "connection.optimizer", supported: false, detail: "helper unavailable" },
      ]),
    ).toContain("helper unavailable");
    expect(
      connectionModeCapabilityIssue("optimizer", [
        { key: "connection.optimizer", supported: true, detail: "helper ready" },
      ]),
    ).toBeNull();
    expect(
      connectionModeCapabilityIssue("optimizer", [
        { key: "connection.tun", supported: false, detail: "TUN helper unavailable" },
      ]),
    ).toContain("TUN helper unavailable");
    expect(
      connectionModeCapabilityIssue("tun+local-proxy", [
        { key: "connection.tun", supported: false, detail: "signed extension missing" },
      ]),
    ).toContain("signed extension missing");
    expect(
      connectionModeCapabilityIssue("tun+system-proxy", [
        { key: "connection.tun", supported: true, detail: "ok" },
        { key: "connection.system_proxy", supported: false, detail: "OS proxy unsupported" },
      ]),
    ).toContain("OS proxy unsupported");
    expect(connectionModeCapabilityIssue("local-proxy", [])).toBeNull();
    expect(connectionModeCapabilityIssue("native", [])).toContain("not confirmed");
    expect(
      connectionModeCapabilityIssue("native", [
        { key: "connection.native_vpn", supported: false, detail: "requires the signed extension" },
      ]),
    ).toContain("requires the signed extension");
    expect(
      connectionModeCapabilityIssue("native", [
        { key: "connection.native_vpn", supported: true, detail: "ok" },
      ]),
    ).toBeNull();
    expect(tipForMode("tun+system-proxy")?.tone).toBe("warning");
    expect(tipForMode("tun+system-proxy")?.body).toContain("two layers");
    expect(tipForMode("local-proxy")?.body).toContain("Configure apps manually");
    expect(tipForMode("optimizer")?.title).toContain("Optimizer only");
    expect(tipForMode("optimizer")?.body).toContain("directly");
    expect(TIP_PAGES.map((page) => page.id)).toEqual([
      "connection", "profiles", "optimizer", "network-testing", "settings",
    ]);
    expect(TIP_PAGES[0].tips).toHaveLength(8);
    expect(TIP_PAGES[0].tips.map((tip) => tip.id)).toContain("connection:session-details");
    expect(TIP_PAGES[0].tips.filter((tip) => tip.optional)).toHaveLength(1);
    expect(Object.values(FEATURE_DISCOVERY_TIPS).map((tip) => tip.id)).toEqual([
      "connection:session-details",
      "profiles:import-profile",
      "optimizer:priority",
      "network-testing:overview",
      "settings:view-preferences",
    ]);
    expect(Object.values(FEATURE_DISCOVERY_TIPS).every((tip) => tip.optional && tip.tone === "info")).toBe(true);
    for (const platform of ["macos", "linux", "windows", "other"] as const) {
      expect(
        connectionModeOptionsForPlatform(platform).map((option) => option.id),
      ).toContain("optimizer");
    }
    expect(tipForMode("native", "macos")?.title).toContain("Native macOS VPN profile");
    expect(tipForMode("native", "macos")?.body).toContain("Login Items & Extensions");
    expect(tipForMode("native", "linux")).toBeUndefined();
    expect(tipForMode("native", "windows")).toBeUndefined();
    expect(
      connectionModeOptionsForPlatform("macos").map((option) => option.id),
    ).toContain("native");
    for (const platform of ["linux", "windows", "other"] as const) {
      expect(
        connectionModeOptionsForPlatform(platform).map((option) => option.id),
      ).not.toContain("native");
    }
    expect(tipPagesForPlatform("linux")[0].tips.map((tip) => tip.id)).not.toContain(
      "connection:native",
    );
    expect(tipPagesForPlatform("macos")[0].tips.map((tip) => tip.id)).toContain(
      "connection:native",
    );

    expect(nativeMacSetupReady(false, null)).toBe(true);
    expect(nativeMacSetupReady(true, null)).toBe(false);
    expect(
      nativeMacSetupReady(true, { code: 3, state: "activated", message: "active" }),
    ).toBe(true);
    expect(
      nativeMacSetupReady(true, { code: 2, state: "needs_approval", message: "approve" }),
    ).toBe(false);
    expect(
      nativeMacSetupIssue(true, { code: 3, state: "activated", message: "active" }),
    ).toBeNull();
    expect(
      nativeMacSetupIssue(true, { code: 2, state: "needs_approval", message: "approve" }),
    ).toContain("Login Items & Extensions");
    expect(
      nativeMacSetupIssue(true, { code: 4, state: "failed", message: "signed build required" }),
    ).toBe("signed build required");
    expect(
      nativeMacSetupIssue(true, { code: 0, state: "idle", message: "not installed" }),
    ).toContain("Open Permissions");

    const readyCapabilities = [
      { key: "connection.tun", supported: true, detail: "ready" },
      { key: "connection.system_proxy", supported: true, detail: "ready" },
      { key: "connection.native_vpn", supported: true, detail: "ready" },
      { key: "connection.optimizer", supported: true, detail: "ready" },
    ];
    for (const platform of ["macos", "linux", "windows", "other"] as const) {
      for (const option of CONNECTION_MODE_OPTIONS) {
        const decision = connectionModeDecision(
          option.id,
          platform,
          readyCapabilities,
          platform === "macos" && option.id === "native"
            ? { code: 3, state: "activated", message: "active" }
            : null,
        );
        expect(decision.offered).toBe(platform === "macos" || option.id !== "native");
        expect(decision.selectable).toBe(decision.offered);
        if (!decision.offered) {
          expect(decision.issue).toBeTruthy();
          expect(decision.alternatives.length).toBeGreaterThan(0);
          expect(decision.alternatives).not.toContain("native");
        } else {
          expect(decision.issue).toBeNull();
        }
      }
    }
    const blocked = connectionModeDecision("tun+system-proxy", "linux", [
      { key: "connection.tun", supported: true, detail: "tun ready" },
      { key: "connection.system_proxy", supported: false, detail: "headless session" },
    ]);
    expect(blocked.offered).toBe(true);
    expect(blocked.selectable).toBe(false);
    expect(blocked.issue).toContain("System proxy");
    expect(blocked.alternatives).toEqual(
      expect.arrayContaining(["tun", "tun+local-proxy", "local-proxy", "optimizer"]),
    );
    expect(blocked.alternatives).not.toContain("system-proxy");
    const unsignedNative = connectionModeDecision("native", "macos", readyCapabilities, {
      code: 4,
      state: "failed",
      message: "signed build required",
    });
    expect(unsignedNative.selectable).toBe(false);
    expect(unsignedNative.issue).toContain("signed build required");
  });

  it("dismisses individual tips and resets all tips of a page together", () => {
    const storage = memoryStorage();
    expect(readDismissedTips(storage)).toEqual([]);
    let dismissed = dismissTip([], "connection:tun+system-proxy", storage);
    dismissed = dismissTip(dismissed, "connection:local-proxy", storage);
    expect(dismissed).toEqual(["connection:tun+system-proxy", "connection:local-proxy"]);
    expect(readDismissedTips(storage)).toEqual(dismissed);
    expect(parseDismissedTips(storage.getItem(DISMISSED_TIPS_KEY))).toEqual(dismissed);

    const afterReset = resetPageTips(dismissed, "connection", storage);
    expect(afterReset).toEqual([]);
    expect(readDismissedTips(storage)).toEqual([]);
    expect(parseDismissedTips("not json")).toEqual([]);
    expect(parseDismissedTips(JSON.stringify(["a", 2, "a", null]))).toEqual(["a"]);
    writeDismissedTips(["connection:tun"], storage);
    expect(readDismissedTips(storage)).toEqual(["connection:tun"]);
    expect(dismissTip(["other:page:tip"], "connection:tun", storage)).toEqual([
      "other:page:tip",
      "connection:tun",
    ]);
    expect(resetPageTips(["connection:tun", "other:page:tip"], "connection", storage)).toEqual([
      "other:page:tip",
    ]);
  });

  it("tracks temporary session dismissal separately and resets individual optional tips", () => {
    const storage = memoryStorage();
    dismissTipForSession("profiles:import-profile");
    dismissTipForSession("settings:view-preferences");
    expect(readSessionDismissedTips()).toEqual([
      "profiles:import-profile",
      "settings:view-preferences",
    ]);
    const dismissed = dismissTip([], "profiles:import-profile", storage);
    expect(readDismissedTips(storage)).toEqual(["profiles:import-profile"]);

    expect(resetTip(dismissed, "profiles:import-profile", storage)).toEqual([]);
    expect(readDismissedTips(storage)).toEqual([]);
    expect(readSessionDismissedTips()).toEqual(["settings:view-preferences"]);

    resetPageTips(dismissed, "profiles", storage);
    expect(readSessionDismissedTips()).toEqual(["settings:view-preferences"]);
    resetSessionDismissedTips();
    expect(readSessionDismissedTips()).toEqual([]);
  });
});
