import { afterEach, describe, expect, it, vi } from "vitest";
import {
  applyWindowBehavior,
  normalizeWindowBehavior,
  trayActionLabels,
} from "./lifecycle";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("desktop lifecycle and tray behavior", () => {
  it("filters unknown, duplicate and excess tray actions", () => {
    const normalized = normalizeWindowBehavior({
      close_to_tray: true,
      start_minimized: false,
      tray_actions: ["show", "show", "shell", "toggle_connection", "quit"],
    });
    expect(normalized.tray_actions).toEqual(["show", "toggle_connection", "quit"]);
    expect(normalized.close_to_tray).toBe(true);
    expect(trayActionLabels.toggle_connection).toContain("disconnect");
  });

  it("sends saved window behavior to the desktop host and stays a no-op in browsers", async () => {
    expect(
      await applyWindowBehavior({
        close_to_tray: false,
        start_minimized: false,
        tray_actions: ["show", "quit"],
      }),
    ).toBe(false);

    const invoke = vi.fn(async (_command: string, args?: { request?: unknown }) => args?.request);
    vi.stubGlobal("window", { __TAURI_INTERNALS__: { invoke } });
    expect(
      await applyWindowBehavior({
        close_to_tray: false,
        start_minimized: true,
        dock_visibility: "when_visible",
        tray_actions: ["show", "show", "shell", "quit"],
      }),
    ).toBe(true);
    expect(invoke).toHaveBeenCalledWith("set_window_behavior", {
      request: {
        close_to_tray: false,
        start_minimized: true,
        dock_visibility: "when_visible",
        tray_actions: ["show", "quit"],
      },
    });
  });
});
