import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseDeepLink } from "./deepLinks";
import { normalizeWindowBehavior } from "./lifecycle";
import { parseBackupJson } from "./screens/SettingsScreen";

const read = (relative: string) => readFileSync(new URL(relative, import.meta.url), "utf8");

describe("desktop security boundary regressions", () => {
  it("keeps Tauri capability least privilege and self-only CSP", () => {
    const capability = read("../../../apps/ordonnanz-desktop/capabilities/default.json");
    expect(capability).toContain("core:default");
    for (const forbidden of ["shell:", "fs:", "http:", "process:", "dialog:"]) {
      expect(capability).not.toContain(forbidden);
    }
    const conf = read("../../../apps/ordonnanz-desktop/tauri.conf.json");
    expect(conf).toContain("default-src 'self'");
    expect(conf).toContain("connect-src ipc:");
    expect(conf).not.toContain("unsafe-eval");
    expect(conf).toContain("minWidth");
  });

  it("rejects unsafe deep links, oversized tray lists and secret-bearing backups", () => {
    expect(parseDeepLink("https://example.com")).toBeNull();
    expect(parseDeepLink("ordonnanz://show/unknown")).toBeNull();
    expect(parseDeepLink("ordonnanz://import?link=javascript%3Aalert(1)")).toBeNull();
    expect(parseDeepLink("ordonnanz://connect?profile=../x")).toBeNull();
    const importAction = parseDeepLink("ordonnanz://import?link=vless%3A%2F%2F00112233-4455-6677-8899-aabbccddeeff%40example.net%3A443");
    expect(importAction && "requires_confirmation" in importAction && importAction.requires_confirmation).toBe(true);
    const behavior = normalizeWindowBehavior({
      close_to_tray: true,
      start_minimized: false,
      tray_actions: ["show", "show", "shell", "quit"],
    });
    expect(behavior.tray_actions).toEqual(["show", "quit"]);
    expect(() => parseBackupJson(JSON.stringify({ schema_version: 1, settings: { schema_version: 2 } }))).toThrow();
  });

  it("keeps secrets out of committed desktop fixtures and docs", () => {
    const files = [
      "../../../apps/ordonnanz-desktop/tauri.conf.json",
      "../../../apps/ordonnanz-desktop/macos/signing-manifest.json",
      "../../../apps/ordonnanz-desktop/macos/ExportOptions.plist",
      "bridge/bridge-contract.json",
      "../../../tests/fixtures/desktop/ne-ipc.json",
    ].map(read);
    for (const content of files) {
      expect(content).not.toMatch(/BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY/);
      expect(content).not.toMatch(/ghp_[A-Za-z0-9]{20,}/);
      expect(content).not.toMatch(/goal-link\.txt/);
    }
  });

  it("bounds extension IPC and keeps the control socket local-only", () => {
    const ipc = read("../../../crates/ordonnanz-platform/src/ne_ipc.rs");
    expect(ipc).toContain("MAX_PAYLOAD: usize = 4096");
    expect(ipc).toContain("UnsupportedVersion");
    expect(ipc).toContain("PayloadTooLarge");
    const shim = read("../../../apps/ordonnanz-desktop/src/ne_ipc.rs");
    expect(shim).toContain("pub use ordonnanz_platform::ne_ipc::*;");
    const bridge = read("../../../apps/ordonnanz-desktop/src/bridge.rs");
    expect(bridge).toContain("path.starts_with(\"/v1/\")");
    expect(bridge).toContain("validate_bridge_request");
    expect(bridge).toContain("redact");
  });
});
