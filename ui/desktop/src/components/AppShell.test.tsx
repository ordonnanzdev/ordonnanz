import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AppShell } from "./AppShell";
import { NAV_GROUPS, SCREENS, screenFromHash, screenLocationFromHash } from "../navigation";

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

  it("renders an expanded mobile drawer with accessible controls", () => {
    const html = renderToStaticMarkup(
      <AppShell active="connection" onNavigate={() => undefined} initialDrawerOpen>
        <p>Body</p>
      </AppShell>,
    );
    expect(html).toContain("app-shell--drawer-open");
    expect(html).toContain('aria-expanded="true"');
    expect(html).toContain('aria-controls="primary-sidebar"');
  });
});
