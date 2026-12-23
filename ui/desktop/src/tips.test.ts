import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  CONNECTION_MODE_OPTIONS,
  connectionModeCapabilityIssue,
  connectionModeLabel,
  connectionModeOptionsForPlatform,
  nativeMacSetupIssue,
  nativeMacSetupReady,
} from "./connectionModes";
import {
  DISMISSED_TIPS_KEY,
  TIP_PAGES,
  dismissTip,
  parseDismissedTips,
  readDismissedTips,
  resetPageTips,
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
    expect(TIP_PAGES).toHaveLength(1);
    expect(TIP_PAGES[0].id).toBe("connection");
    expect(TIP_PAGES[0].tips).toHaveLength(7);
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
});
