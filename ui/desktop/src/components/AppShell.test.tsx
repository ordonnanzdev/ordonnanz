import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppShell } from "./AppShell";
import { CoreStatusProvider, createCoreStatusStore } from "../coreStatus";
import { DesktopLayoutProvider } from "../desktopLayout";
import type { StatusResponse } from "../bridge/types";
import { COMPACT_NAV_GROUPS, NAV_GROUPS, SCREENS, screenFromHash, screenLocationFromHash } from "../navigation";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("desktop app shell and navigation", () => {
  it("groups every planned screen and resolves hash routes", () => {
    const ids = SCREENS.map((screen) => screen.id);
    expect(ids).toContain("connection");
    expect(ids).not.toContain("profile-editor");
    expect(ids).not.toContain("subscriptions");
    expect(screenFromHash("#profile-editor?profile=work")).toBe("profiles");
    expect(screenFromHash("#subscriptions")).toBe("profiles");
    expect(ids).toContain("route-tester");
    expect(ids).not.toContain("testing");
    expect(NAV_GROUPS.find(({ id }) => id === "network")?.screens[2]?.title).toBe("Network Testing");
    expect(ids).toContain("diagnostics");
    expect(NAV_GROUPS.map((group) => group.label)).toEqual(["Connection", "Traffic", "Network", "System"]);
    expect(screenFromHash("#settings")).toBe("settings");
    expect(screenLocationFromHash("#/dns?tab=resolvers")).toEqual({
      screen: "routing", query: "", routingTab: "dns",
    });
    expect(screenLocationFromHash("#routing?tab=dns").routingTab).toBe("dns");
    expect(screenLocationFromHash("#routing").routingTab).toBe("rules");
    expect(ids).not.toContain("dns");
    expect(screenFromHash("#not-a-screen")).toBe("connection");
    expect(screenLocationFromHash("#connections?q=tcp%20blocked")).toEqual({
      screen: "connections",
      query: "tcp blocked",
    });
    expect(screenLocationFromHash("#routing-system").query).toBe("");
    expect(screenLocationFromHash("#settings?q=ignored").query).toBe("");
    expect(screenLocationFromHash("#testing")).toEqual({
      screen: "route-tester", query: "", networkTestTab: "connection",
    });
    expect(screenLocationFromHash("#route-tester")).toEqual({
      screen: "route-tester", query: "", networkTestTab: "route",
    });
    expect(screenLocationFromHash("#network-testing?tab=route").networkTestTab).toBe("route");
    expect(screenLocationFromHash("#network-testing").networkTestTab).toBe("connection");
  });

  it("renders skip link, landmarks, groups and active page state", () => {
    const html = renderToStaticMarkup(
      <AppShell active="profiles" onNavigate={() => undefined} actions={<button type="button">Import</button>}>
        <p>Screen body</p>
      </AppShell>,
    );
    expect(html).toContain('href="#main-content"');
    expect(html).toContain("Skip to main content");
    expect(html).toContain('aria-label="Primary navigation"');
    const brandName = html.match(/<p class="app-shell__brand-name">(.*?)<\/p>/)?.[1];
    expect(brandName?.replace(/<[^>]+>/g, "")).toBe("ordonnanz alpha");
    expect(html).toContain('id="main-content"');
    expect(html).toContain('aria-current="page"');
    expect(html).toContain("Profiles");
    expect(html).toContain("Screen body");
    expect(html).toContain('aria-label="Open navigation"');
    expect(html).toContain('aria-expanded="false"');
  });

  it("exposes a persistent desktop sidebar toggle and collapses to a flat accessible icon rail", () => {
    const expanded = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="compact">
        <AppShell active="connection" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </DesktopLayoutProvider>,
    );
    expect(expanded).not.toContain('data-sidebar-collapsed="true"');
    expect(expanded).toContain('class="app-shell__sidebar-toggle"');
    expect(expanded).toContain('aria-label="Collapse sidebar"');
    expect(expanded).toContain('title="Collapse sidebar"');
    expect(expanded).toContain('aria-controls="primary-sidebar"');
    expect(expanded).toContain('aria-expanded="true"');
    expect(expanded).toContain('data-icon="panelLeftClose"');
    expect(expanded).toContain('aria-label="Profiles quick access"');
    expect(expanded).toContain("app-shell__group--collapsible");

    const collapsed = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="compact" initialSidebarCollapsed>
        <AppShell active="routing" routingTab="dns" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </DesktopLayoutProvider>,
    );
    expect(collapsed).toContain('data-sidebar-collapsed="true"');
    expect(collapsed).toContain('class="app-rail-item');
    expect(collapsed).toContain('class="app-shell__rail-nav" aria-label="Primary navigation"');
    expect(collapsed).toContain('aria-label="Expand sidebar"');
    expect(collapsed).toContain('title="Expand sidebar"');
    expect(collapsed).toContain('aria-expanded="false"');
    expect(collapsed).toContain('data-icon="panelLeftOpen"');
    expect(collapsed).toContain('aria-label="DNS"');
    expect(collapsed).toContain('title="DNS"');
    expect(collapsed).toContain('title="Connection · Ctrl+1"');
    expect(collapsed).toContain('aria-current="page"');
    expect(collapsed).not.toContain('aria-label="Profiles quick access"');
    expect(collapsed).not.toContain("app-shell__brand-tag");
    expect(collapsed).not.toContain("app-shell__group--collapsible");
    for (const group of COMPACT_NAV_GROUPS) {
      for (const screen of group.screens) {
        expect(collapsed).toContain(`aria-label="${screen.title.replaceAll("&", "&amp;")}"`);
      }
    }
    expect(collapsed.match(/class="app-rail-item/g)?.length).toBe(
      COMPACT_NAV_GROUPS.reduce((count, group) => count + group.screens.length, 0),
    );

    const detailed = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="detailed" initialSidebarCollapsed>
        <AppShell active="settings" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </DesktopLayoutProvider>,
    );
    expect(detailed).toContain('data-layout="detailed"');
    expect(detailed).toContain('data-sidebar-collapsed="true"');
    for (const group of NAV_GROUPS) {
      for (const screen of group.screens) {
        expect(detailed).toContain(`aria-label="${screen.title.replaceAll("&", "&amp;")}"`);
      }
    }
    const shellCss = readFileSync(new URL("./shell.css", import.meta.url), "utf8");
    expect(shellCss).toContain('--sidebar-width: 72px');
    expect(shellCss).toContain("transition: grid-template-columns var(--motion-panel) var(--motion-ease)");
    expect(shellCss).toContain(".app-rail-item");
    expect(shellCss).toContain(".app-shell__sidebar-toggle");
  });

  it("restores collapsed desktop preference without leaking it into the mobile drawer", () => {
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => key === "ordonnanz.desktop.sidebarCollapsed" ? "true" : null,
      },
      matchMedia: () => ({
        matches: false,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
      }),
    });
    const mobile = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="compact">
        <AppShell active="connection" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </DesktopLayoutProvider>,
    );
    expect(mobile).not.toContain('data-sidebar-collapsed="true"');
    expect(mobile).not.toContain('class="app-shell__sidebar-toggle"');
    expect(mobile).toContain('aria-label="Open navigation"');
    expect(mobile).toContain('aria-label="Profiles quick access"');
    expect(mobile).toContain('class="app-shell__brand-tag">desktop client');

    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => key === "ordonnanz.desktop.sidebarCollapsed" ? "true" : null,
      },
      matchMedia: () => ({
        matches: true,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
      }),
    });
    const desktop = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="compact">
        <AppShell active="connection" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </DesktopLayoutProvider>,
    );
    expect(desktop).toContain('data-sidebar-collapsed="true"');
    expect(desktop).toContain('class="app-shell__sidebar-toggle"');
    expect(desktop).not.toContain('aria-label="Profiles quick access"');
  });

  it("renders an expanded mobile drawer with accessible controls", () => {
    const html = renderToStaticMarkup(
      <AppShell active="connection" onNavigate={() => undefined} initialDrawerOpen>
        <p>Body</p>
      </AppShell>,
    );
    expect(html).toContain("app-shell--drawer-open");
    expect(html).toContain('aria-label="Close navigation"');
    expect(html).toContain('aria-expanded="true"');
    expect(html).toContain('aria-controls="primary-sidebar"');
  });

  it("defaults to Compact and marks DNS as the only current sidebar entry", () => {
    const html = renderToStaticMarkup(
      <AppShell active="routing" routingTab="dns" onNavigate={() => undefined}>
        <p>Body</p>
      </AppShell>,
    );
    expect(html).toContain('data-layout="compact"');
    expect(html).toContain('href="https://ordonnanzdev.github.io/docs"');
    expect(html).toContain("<h1>DNS</h1>");
    expect(html.match(/aria-current="page"/g)).toHaveLength(1);
    expect(html).toMatch(/aria-current="page"[^>]*>.*?<span>DNS<\/span><\/button>/);
    for (const screen of SCREENS) {
      expect(html).toContain(`<span>${screen.title.replaceAll("&", "&amp;")}</span>`);
    }
    expect(html).toContain("app-shell__group--collapsible");
    expect(html).toContain("Tools");
    expect(html).toContain("System");
    expect(html).toContain('aria-label="Profiles quick access"');
    expect(html).toContain("app-nav-item__icon");
    expect(html).toContain('data-icon="power"');
    expect(html).not.toMatch(/[◉▤⇄⑂◈➤⬢☰◫⚡⚙✓ⓘ]/);
    const essentials = COMPACT_NAV_GROUPS.find((group) => group.id === "essentials")?.screens.map((screen) => screen.title) ?? [];
    expect(essentials.slice(-2)).toEqual(["Optimizer", "Settings"]);
    expect(html).toContain('aria-label="More header actions"');
    expect(html).toContain('aria-haspopup="menu"');
  });

  it("keeps responsive header utilities grouped behind an accessible overflow on narrow layouts", () => {
    const shellCss = readFileSync(new URL("./shell.css", import.meta.url), "utf8");
    const compactCss = readFileSync(new URL("./compact.css", import.meta.url), "utf8");
    const uiCss = readFileSync(new URL("./ui.css", import.meta.url), "utf8");
    expect(shellCss).toContain(".app-shell__utilities");
    expect(shellCss).toContain(".app-shell__header-more");
    expect(shellCss).toContain("@media (max-width: 1024px)");
    expect(shellCss).toContain("min-block-size: 44px");
    expect(shellCss).toContain(".app-shell__title-main");
    expect(shellCss).toContain("grid-column: 1;");
    expect(compactCss).toContain("min-block-size: 44px");
    expect(uiCss).toContain(".ui-tabs--vertical");
    expect(uiCss).toContain(".ui-toolbar");
    expect(uiCss).toContain(".ui-table");
    expect(uiCss).toContain("prefers-reduced-motion");
  });

  it("keeps every destination reachable in Detailed with expanded groups and inline info", () => {
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="detailed">
        <AppShell active="connection" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </DesktopLayoutProvider>,
    );
    expect(html).toContain('data-layout="detailed"');
    expect(html).not.toContain("app-shell__group--collapsible");
    expect(html).toContain('<p class="app-shell__brand-tag">desktop client</p>');
    expect(html).not.toContain('<p class="eyebrow">');
    expect(html).toContain("Connect or disconnect, inspect live status and egress");
    expect(html).toContain('aria-label="Profiles quick access"');
    for (const screen of SCREENS) {
      expect(html).toContain(`<span>${screen.title.replaceAll("&", "&amp;")}</span>`);
    }
  });

  it("shows session details by default in both layouts and restores a collapsed inspector", () => {
    const compact = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="compact">
        <AppShell active="connection" onNavigate={() => undefined}><p>Body</p></AppShell>
      </DesktopLayoutProvider>,
    );
    const detailed = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="detailed">
        <AppShell active="connection" onNavigate={() => undefined}><p>Body</p></AppShell>
      </DesktopLayoutProvider>,
    );
    expect(compact).toMatch(/app-shell__details-button" aria-expanded="true"/);
    expect(detailed).toMatch(/app-shell__details-button" aria-expanded="true"/);
  });

  it("restores persisted layout and inspector preferences", () => {
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => {
          if (key === "ordonnanz.desktop.layout") return "detailed";
          if (key === "ordonnanz.desktop.connectionDetails") return "closed";
          return null;
        },
        setItem: () => undefined,
      },
    });
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider>
        <AppShell active="connection" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </DesktopLayoutProvider>,
    );
    expect(html).toContain('data-layout="detailed"');
    expect(html).toMatch(/class="app-shell__shortcuts-button app-shell__details-button" aria-expanded="false" aria-controls="connection-session-details"/);
  });

  it("mounts the shared connection quick access directly below Import profile off Connection", () => {
    const store = createCoreStatusStore({
      status: {
        state: "active",
        profile: "Demo Harbor",
        since: 1_700_000_000,
        generation: 2,
        bytes_up: 2048,
        bytes_down: 16384,
        resolver: null,
        last_exit_reason: null,
      } satisfies StatusResponse,
      unavailable: false,
    });
    const render = (active: "connection" | "profiles", enabled = true) => renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="compact" initialSidebarConnectionPanel={enabled}>
        <CoreStatusProvider store={store}>
          <AppShell active={active} onNavigate={() => undefined}>
            <p>Body</p>
          </AppShell>
        </CoreStatusProvider>
      </DesktopLayoutProvider>,
    );
    const profiles = render("profiles");
    expect(profiles).toContain('aria-label="Profiles quick access"');
    expect(profiles).toContain('aria-label="Connection quick access"');
    expect(profiles).toContain("Connected");
    expect(profiles).toContain("Demo Harbor");
    expect(profiles.indexOf("Import profile")).toBeLessThan(profiles.indexOf('aria-label="Connection quick access"'));
    expect(profiles.indexOf('aria-label="Connection quick access"')).toBeLessThan(profiles.indexOf("</aside>"));

    const connection = render("connection");
    expect(connection).not.toContain('aria-label="Connection quick access"');
    expect(connection).not.toContain("sidebar-connection-slot");

    const disabled = render("profiles", false);
    expect(disabled).not.toContain('aria-label="Connection quick access"');
    expect(disabled).not.toContain("sidebar-connection-slot");
  });

  it("offers a compact rail shortcut instead of duplicating the expanded panel when collapsed", () => {
    const store = createCoreStatusStore({
      status: {
        state: "active",
        profile: "Demo Harbor",
        since: 1_700_000_000,
        generation: 2,
        bytes_up: 2048,
        bytes_down: 16384,
        resolver: null,
        last_exit_reason: null,
      } satisfies StatusResponse,
      unavailable: false,
    });
    const render = (active: "connection" | "profiles", enabled = true) => renderToStaticMarkup(
      <DesktopLayoutProvider
        initialLayout="compact"
        initialSidebarCollapsed
        initialSidebarConnectionPanel={enabled}
      >
        <CoreStatusProvider store={store}>
          <AppShell active={active} onNavigate={() => undefined}>
            <p>Body</p>
          </AppShell>
        </CoreStatusProvider>
      </DesktopLayoutProvider>,
    );
    const profiles = render("profiles");
    expect(profiles).toContain('data-sidebar-collapsed="true"');
    expect(profiles).toContain('class="app-rail-connection"');
    expect(profiles).toContain('aria-label="Open Connection. Connection status: Connected, Demo Harbor."');
    expect(profiles).not.toContain('aria-label="Connection quick access"');
    expect(profiles).not.toContain('class="sidebar-connection"');
    expect(render("connection")).not.toContain('class="app-rail-connection"');
    expect(render("profiles", false)).not.toContain('class="app-rail-connection"');
  });

  it("lets mobile drawers keep the panel below Import profile and respects saved false", () => {
    const status: StatusResponse = {
      state: "active",
      profile: "Demo Harbor",
      since: 1_700_000_000,
      generation: 2,
      bytes_up: 2048,
      bytes_down: 16384,
      resolver: null,
      last_exit_reason: null,
    };
    const store = createCoreStatusStore({ status, unavailable: false });
    vi.stubGlobal("window", {
      localStorage: {
        getItem: () => null,
        setItem: () => undefined,
      },
      matchMedia: () => ({
        matches: false,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
      }),
    });
    const mobile = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="compact">
        <CoreStatusProvider store={store}>
          <AppShell active="profiles" onNavigate={() => undefined} initialDrawerOpen>
            <p>Body</p>
          </AppShell>
        </CoreStatusProvider>
      </DesktopLayoutProvider>,
    );
    expect(mobile).toContain("app-shell--drawer-open");
    expect(mobile).not.toContain('class="sidebar-connection-slot sidebar-connection-slot--rail"');
    expect(mobile).toContain('aria-label="Connection quick access"');
    expect(mobile.indexOf("Import profile")).toBeLessThan(mobile.indexOf('aria-label="Connection quick access"'));

    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) => key === "ordonnanz.desktop.sidebarConnectionPanel" ? "false" : null,
        setItem: () => undefined,
      },
      matchMedia: () => ({
        matches: true,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
      }),
    });
    const disabled = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="compact">
        <CoreStatusProvider store={store}>
          <AppShell active="profiles" onNavigate={() => undefined}>
            <p>Body</p>
          </AppShell>
        </CoreStatusProvider>
      </DesktopLayoutProvider>,
    );
    expect(disabled).not.toContain('aria-label="Connection quick access"');
    expect(disabled).not.toContain('class="app-rail-connection"');
  });
});
