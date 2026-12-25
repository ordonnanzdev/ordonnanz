import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProfileView } from "../bridge/types";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { UiModeProvider } from "../uiMode";
import { ProfilesScreen, type ProfilesScreenProps } from "./ProfilesScreen";
import { profileColumns, reorderProfileColumn } from "./ProfilesTable";
import { ProfileEditorDialog } from "./ProfileEditorDialog";
import { ProfileTestChecks, ProfileTestsDialog } from "./ProfileTestsDialog";

const profiles: ProfileView[] = [
  { name: "work", path: "work.ordn", group: "local", active: true, valid: true, outbound: "proxy" },
  { name: "managed-example", path: "managed.ordn", group: "provider", active: false, valid: true },
];
const groups = {
  groups: [
    { name: "local", count: 1, active: true },
    { name: "provider", count: 1, active: false, subscription_managed: true },
  ],
};

const render = (props: ProfilesScreenProps = {}) => renderToStaticMarkup(
  <ThemeProvider><I18nProvider><UiModeProvider initialMode="basic">
    <ProfilesScreen initialProfiles={profiles} initialGroups={groups} {...props} />
  </UiModeProvider></I18nProvider></ThemeProvider>,
);

describe("Profiles group workflows", () => {
  it("offers a shared more-add menu in local and managed groups", () => {
    for (const html of [render(), render({ initialGroup: "provider" })]) {
      expect(html).toMatch(/<button[^>]*aria-expanded="false"[^>]*aria-haspopup="menu"[^>]*><span>More add options<\/span><\/button>/);
      expect(html).not.toContain("profiles-add-options");
    }
  });

  it("shows grouped rows, tests and actions without selected details", () => {
    const html = render();
    expect(html).toMatch(/<button[^>]+data-shortcut="profiles.add"[^>]+aria-expanded="false"[^>]*><span>Add<\/span><\/button>/);
    expect(html).toContain("More add options");
    expect(html).not.toContain("<summary>More add options</summary>");
    expect(html).toContain("Test result");
    expect(html).toContain("Actions for work");
    expect(html).toContain('data-icon="actionsMenu"');
    expect(html).not.toContain("Move group");
    expect(html).not.toContain("Selected: work");
    expect(html).toContain('class="ui-segmented profiles-groups"');
    expect(html).not.toContain('role="tablist"');
  });

  it("shows selected subscription settings and only matching rows", () => {
    const html = render({
      initialGroup: "provider",
      initialSubscriptions: { subscriptions: [{
        name: "provider", url_hash: "sha256:abc", interval_secs: 1800, enabled: true,
        allow_private: false, filters: { include: [], exclude: [], protocols: [] },
        status: "updated", last_checked_at: 1, last_revision: 2, profile_count: 1,
        profile_ids: ["managed-example"], last_error: null,
      }] },
    });
    expect(html).toContain("Update now");
    const actions = html.slice(html.indexOf('class="subscription-card__actions"'));
    expect(actions.indexOf("Cancel update")).toBeLessThan(actions.indexOf("Delete"));
    expect(actions.indexOf("Delete")).toBeLessThan(actions.indexOf("Edit settings"));
    expect(actions.indexOf("Edit settings")).toBeLessThan(actions.indexOf("Update now"));
    expect(html).not.toContain("Save settings");
    expect(html).toContain("Actions for managed-example");
    expect(html).not.toContain("Actions for work");
    expect(html).not.toContain("Delete profile");
  });

  it("loads saved order and keeps required columns available to reorder", () => {
    expect(profileColumns(["actions", "profile", "profile", "invalid"])).toEqual(["actions", "profile", "group"]);
    expect(reorderProfileColumn(["profile", "group", "test"], "group", "profile")).toEqual(["group", "profile", "test"]);
    const html = render({ initialColumns: ["group", "test", "profile"] });
    expect(html.indexOf(">Group</th>")).toBeLessThan(html.indexOf(">Profile</th>"));
    expect(html).not.toContain(">Traffic used</th>");
  });
});

describe("Profile dialogs", () => {
  it("uses the chosen protocol fields and offers link input for creation", () => {
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider><UiModeProvider initialMode="basic">
      <ProfileEditorDialog open name={null} createInGroup="local"
        initialSource='{"config_version":1,"outbounds":[{"type":"socks","tag":"proxy"}]}' onClose={() => undefined} />
    </UiModeProvider></I18nProvider></ThemeProvider>);
    const footer = html.slice(html.indexOf('<footer class="ui-dialog__footer">'));
    expect(footer).toMatch(/ui-dialog-actions__dismiss[^>]*>.*>Cancel<.*ui-dialog-actions__primary[^>]*>.*>Format<.*>Check<.*>Add profile</);
    expect(html).toContain("Add profile");
    expect(html).toContain("Share link");
    expect(html).toContain("Username");
    expect(html).toContain("HTTP CONNECT upstream");
    expect(html).not.toContain("VLESS user ID");
  });

  it("offers separate and full-profile tests with custom endpoints", () => {
    const html = renderToStaticMarkup(<ProfileTestsDialog profiles={["work"]} onClose={() => undefined} />);
    for (const label of ["Test URL", "Test ping", "Test URL &amp; ping", "Test all", "DNS resolver (optional)"]) {
      expect(html).toContain(label);
    }
  });

  it("shows the chosen path, check label, and inconclusive outcome in test details", () => {
    const detail = "Network test timed out while opening a stream through the current VPN.";
    const html = renderToStaticMarkup(<ProfileTestChecks result={{
      status: "finished", networkPath: "vpn", total: 1,
      checks: [{ label: "URL", status: "unknown", summary: detail, detail }],
    }} />);
    expect(html).toContain("Current VPN");
    expect(html).toMatch(/<strong>URL<\/strong> .*Inconclusive/);
    expect(html).toContain(detail);
    expect(html).not.toContain(">unknown<");
  });
});
