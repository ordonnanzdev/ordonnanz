import { describe, expect, it } from "vitest";
import { formatBytes, formatUnixTime, subscriptionUrl } from "./format";

describe("formatBytes", () => {
  it("keeps small counts in bytes", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
  });

  it("uses binary units with one decimal", () => {
    expect(formatBytes(1024)).toBe("1.0 KiB");
    expect(formatBytes(1536)).toBe("1.5 KiB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MiB");
  });

  it("refuses nonsense quietly", () => {
    expect(formatBytes(-1)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
  });
});

describe("formatUnixTime", () => {
  it("renders UTC timestamps", () => {
    expect(formatUnixTime(0)).toBe("1970-01-01 00:00:00 UTC");
    expect(formatUnixTime(Number.NaN)).toBe("—");
  });
});

describe("subscriptionUrl", () => {
  it("joins the base URL and the subscription id", () => {
    expect(subscriptionUrl("http://127.0.0.1:8787/", "abc")).toBe(
      "http://127.0.0.1:8787/sub/abc",
    );
    expect(subscriptionUrl("http://127.0.0.1:8787", "abc", "clash")).toBe(
      "http://127.0.0.1:8787/sub/abc?format=clash",
    );
  });
});