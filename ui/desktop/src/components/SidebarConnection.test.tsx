import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { StatusResponse } from "../bridge/types";
import { CoreStatusProvider, createCoreStatusStore, type CoreStatusSnapshot } from "../coreStatus";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import {
  SidebarConnectionPanel,
  SidebarConnectionRail,
  sidebarConnectionSummary,
} from "./SidebarConnection";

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

const renderWithSnapshot = (
  snapshot: CoreStatusSnapshot,
  node: ReactNode,
) => {
  const store = createCoreStatusStore(snapshot);
  return renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>
        <CoreStatusProvider store={store}>{node}</CoreStatusProvider>
      </I18nProvider>
    </ThemeProvider>,
  );
};

describe("sidebar connection quick access", () => {
  it("distinguishes lifecycle states and never invents a profile or motion state", () => {
    expect(sidebarConnectionSummary(status({ state: "active", profile: "Demo Harbor" }), true))
      .toEqual({ state: "unavailable", label: "Core unavailable", tone: "danger", profile: null });
    expect(sidebarConnectionSummary(null, false))
      .toEqual({ state: "unknown", label: "Status unknown", tone: "warning", profile: null });
    expect(sidebarConnectionSummary(status({ last_profile: "Last Work" }), false))
      .toEqual({ state: "disconnected", label: "Disconnected", tone: "neutral", profile: null });
    expect(sidebarConnectionSummary(status({ state: "active", profile: "Demo Harbor" }), false))
      .toEqual({ state: "connected", label: "Connected", tone: "success", profile: "Demo Harbor" });
    expect(sidebarConnectionSummary(status({ state: "active", profile: "Demo Harbor", reconnect_pending: true }), false))
      .toMatchObject({ state: "connected", label: "Connected", profile: "Demo Harbor" });
    expect(sidebarConnectionSummary(status({ state: "starting", profile: "Demo Harbor" }), false))
      .toMatchObject({ state: "starting", label: "Connecting", tone: "warning", profile: "Demo Harbor" });
    expect(sidebarConnectionSummary(status({ state: "stopping", profile: "Demo Harbor" }), false))
      .toMatchObject({ state: "stopping", label: "Disconnecting", tone: "warning", profile: "Demo Harbor" });
    expect(sidebarConnectionSummary(status({ state: "error", profile: "Demo Harbor", reconnect_pending: true }), false))
      .toMatchObject({ state: "reconnecting", label: "Reconnecting", tone: "warning", profile: "Demo Harbor" });
    expect(sidebarConnectionSummary(status({ state: "error", profile: "Demo Harbor" }), false))
      .toMatchObject({ state: "error", label: "Connection error", tone: "danger", profile: "Demo Harbor" });
    expect(sidebarConnectionSummary(status({ state: "mystery" }), false))
      .toMatchObject({ state: "unknown", label: "Status unknown" });
  });

  it("renders compact real status, active profile, session telemetry and explicit navigation", () => {
    const html = renderWithSnapshot(
      {
        status: status({
          state: "active",
          profile: "Demo Harbor",
          since: 1_700_000_000,
          generation: 2,
          bytes_up: 2048,
          bytes_down: 16384,
        }),
        unavailable: false,
      },
      <SidebarConnectionPanel present onOpenConnection={() => undefined} />,
    );
    expect(html).toContain('aria-label="Connection quick access"');
    expect(html).toContain('data-state="connected"');
    expect(html).toContain("Connected");
    expect(html).toContain("Demo Harbor");
    expect(html).toContain("Session");
    expect(html).toContain("Down");
    expect(html).toContain("16 KiB");
    expect(html).toContain("Up");
    expect(html).toContain("2 KiB");
    expect(html).toContain("Open Connection");
    expect(html).not.toContain("Protected");
  });

  it("hides telemetry when disconnected, unavailable, unknown or transitioning", () => {
    const cases: Array<[CoreStatusSnapshot, string, string]> = [
      [{ status: status({ last_profile: "Last Work" }), unavailable: false }, "disconnected", "Disconnected"],
      [{ status: null, unavailable: true }, "unavailable", "Core unavailable"],
      [{ status: null, unavailable: false }, "unknown", "Status unknown"],
      [{ status: status({ state: "starting", profile: "Demo Harbor" }), unavailable: false }, "starting", "Connecting"],
      [{ status: status({ state: "stopping", profile: "Demo Harbor" }), unavailable: false }, "stopping", "Disconnecting"],
      [{ status: status({ state: "error", profile: "Demo Harbor", reconnect_pending: true }), unavailable: false }, "reconnecting", "Reconnecting"],
      [{ status: status({ state: "error", profile: "Demo Harbor" }), unavailable: false }, "error", "Connection error"],
    ];
    for (const [snapshot, state, label] of cases) {
      const html = renderWithSnapshot(
        snapshot,
        <SidebarConnectionPanel present onOpenConnection={() => undefined} />,
      );
      expect(html).toContain(`data-state="${state}"`);
      expect(html).toContain(label);
      expect(html).toContain("Open Connection");
      expect(html).not.toContain("Session");
      expect(html).not.toContain("Down ");
      expect(html).not.toContain("Up ");
    }
    const idle = renderWithSnapshot(
      { status: status({ last_profile: "Last Work" }), unavailable: false },
      <SidebarConnectionPanel present onOpenConnection={() => undefined} />,
    );
    expect(idle).not.toContain("Last Work");
    const unavailable = renderWithSnapshot(
      { status: status({ state: "active", profile: "Demo Harbor" }), unavailable: true },
      <SidebarConnectionPanel present onOpenConnection={() => undefined} />,
    );
    expect(unavailable).not.toContain("Demo Harbor");
    expect(unavailable).not.toContain("Connected");
  });

  it("shows session telemetry unavailable instead of inventing counters", () => {
    const html = renderWithSnapshot(
      {
        status: status({
          state: "active",
          profile: "Demo Harbor",
          bytes_up: Number.NaN,
          bytes_down: Number.NaN,
        }),
        unavailable: false,
      },
      <SidebarConnectionPanel present onOpenConnection={() => undefined} />,
    );
    expect(html).toContain("Session telemetry unavailable");
    expect(html).not.toContain("Down ");
    expect(html).not.toContain("Up ");
  });

  it("renders a compact rail status shortcut instead of the expanded panel", () => {
    const html = renderWithSnapshot(
      {
        status: status({ state: "active", profile: "Demo Harbor" }),
        unavailable: false,
      },
      <SidebarConnectionRail present onOpenConnection={() => undefined} />,
    );
    expect(html).toContain('class="app-rail-connection"');
    expect(html).toContain('aria-label="Open Connection. Connection status: Connected, Demo Harbor."');
    expect(html).toContain('title="Open Connection. Connection status: Connected, Demo Harbor."');
    expect(html).toContain('data-state="connected"');
    expect(html).toContain("app-rail-connection__dot ui-tone--success");
    expect(html).not.toContain('aria-label="Connection quick access"');
    expect(html).not.toContain('class="sidebar-connection"');
  });

  it("renders nothing before an off-Connection reveal and keeps exit controls inaccessible", () => {
    expect(renderToStaticMarkup(
      <SidebarConnectionPanel present={false} onOpenConnection={() => undefined} />,
    )).toBe("");
    const source = readFileSync(new URL("./SidebarConnection.tsx", import.meta.url), "utf8");
    expect(source).toContain("DIALOG_EXIT_MS");
    expect(source).toContain("reducedMotionActive()");
    expect(source).toContain("aria-hidden={closing ? true : undefined}");
    expect(source).toContain("inert={closing ? true : undefined}");
  });

  it("uses shared motion tokens for the upward reveal and reduced-motion exit", () => {
    const css = readFileSync(new URL("./shell.css", import.meta.url), "utf8");
    expect(css).toContain(".sidebar-connection-slot {");
    expect(css).toContain("animation: sidebar-connection-slot-in var(--motion-panel) var(--motion-ease) both");
    expect(css).toContain("animation: sidebar-connection-content-in var(--motion-base) var(--motion-ease) both");
    expect(css).toContain(".sidebar-connection-slot[data-closing=\"true\"]");
    expect(css).toContain("@keyframes sidebar-connection-slot-in { from { grid-template-rows: 0fr;");
    expect(css).toContain("@keyframes sidebar-connection-content-in { from { opacity: 0; transform: translateY(8px); }");
    expect(css).toContain("@keyframes sidebar-connection-content-out");
    expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\) \{\s*\.sidebar-connection-slot, \.sidebar-connection-slot__inner \{ animation: none; \}/);
    expect(css).toContain('.theme-root[data-motion="reduced"] .sidebar-connection-slot');
    expect(css).not.toContain("animation: all");
  });

  it("notifies isolated status subscribers without coupling them to shell renders", () => {
    const store = createCoreStatusStore();
    let notifications = 0;
    const unsubscribe = store.subscribe(() => {
      notifications += 1;
    });
    expect(store.getSnapshot()).toEqual({ status: null, unavailable: false });
    const next = { status: status({ state: "active", bytes_up: 10 }), unavailable: false };
    store.setSnapshot(next);
    expect(store.getSnapshot()).toBe(next);
    expect(notifications).toBe(1);
    unsubscribe();
    store.setSnapshot({ status: null, unavailable: true });
    expect(notifications).toBe(1);
  });
});
