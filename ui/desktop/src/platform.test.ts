import { afterEach, describe, expect, it, vi } from "vitest";
import { currentPlatform, detectPlatform } from "./platform";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("desktop platform detection", () => {
  it("classifies macOS, Linux and Windows user agents", () => {
    expect(
      detectPlatform("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15"),
    ).toBe("macos");
    expect(
      detectPlatform("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"),
    ).toBe("linux");
    expect(
      detectPlatform("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"),
    ).toBe("windows");
    expect(detectPlatform("Node.js/24")).toBe("other");
    expect(detectPlatform(undefined)).toBe("other");
  });

  it("reads the running webview user agent", () => {
    vi.stubGlobal("navigator", {
      userAgent: "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/605.1.15",
    });
    expect(currentPlatform()).toBe("linux");
    vi.stubGlobal("navigator", {
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15",
    });
    expect(currentPlatform()).toBe("windows");
  });
});
