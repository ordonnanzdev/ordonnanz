import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProfileView } from "../bridge/types";
import { filterSidebarProfiles, SidebarProfiles } from "./SidebarProfiles";

const manyProfiles: ProfileView[] = Array.from({ length: 7 }, (_, index) => ({
  name: `Profile ${index + 1}`,
  path: `/tmp/profile-${index + 1}.ordn`,
  group: index < 5 ? "local" : "work",
  active: index === 0,
  valid: index !== 2,
  outbound: index % 2 ? "Trojan" : "VLESS",
}));

describe("sidebar profile quick access", () => {
  it("filters profiles by group and search query", () => {
    expect(filterSidebarProfiles(manyProfiles, "local", "").map((profile) => profile.name)).toEqual([
      "Profile 1", "Profile 2", "Profile 3", "Profile 4", "Profile 5",
    ]);
    expect(filterSidebarProfiles(manyProfiles, "local", " 4 ").map((profile) => profile.name)).toEqual(["Profile 4"]);
    expect(filterSidebarProfiles(manyProfiles, "work", "missing")).toEqual([]);
  });

  it("renders search for long lists, group choices, active state and disabled invalid profiles", () => {
    const html = renderToStaticMarkup(
      <SidebarProfiles
        initialProfiles={manyProfiles}
        initialGroups={[
          { name: "local", count: 5, active: true },
          { name: "work", count: 2, active: false },
        ]}
        activeProfile="Profile 1"
      />,
    );
    expect(html).toContain('aria-label="Profiles quick access"');
    expect(html).toContain("Profile group");
    expect(html).toContain("Search profiles");
    expect(html).toContain('aria-label="Select profile Profile 1 (active)"');
    expect(html).toContain('data-active="true"');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*aria-label="Select profile Profile 3"/);
    expect(html).toContain("Import profile");
  });

  it("omits search for short lists and describes an empty group honestly", () => {
    const html = renderToStaticMarkup(
      <SidebarProfiles
        initialProfiles={manyProfiles.slice(0, 2).map((profile) => ({ ...profile, group: "work" }))}
        initialGroups={[{ name: "local", count: 0, active: false }, { name: "work", count: 2, active: false }]}
        activeProfile="Profile 1"
      />,
    );
    expect(html).not.toContain("Search profiles");
    expect(html).toContain("Select profile Profile 1");
  });
});
