import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ActionPopover } from "./ActionPopover";
import { Button } from "./ui";
import { canUseMobileSheet, nextMenuIndex, triggerShouldOpenPopover } from "./useAnchoredPopover";

describe("shared action menu behavior", () => {
  it("keeps a mounted or exiting popup closed when the trigger is activated again", () => {
    expect(triggerShouldOpenPopover(false)).toBe(true);
    expect(triggerShouldOpenPopover(true)).toBe(false);
  });

  it("keeps the original trigger outside a mobile sheet's hit area", () => {
    expect(canUseMobileSheet(390, 844, 697, 520)).toBe(false);
    expect(canUseMobileSheet(390, 844, 80, 520)).toBe(true);
    expect(canUseMobileSheet(390, 400, 180, 384)).toBe(false);
    expect(canUseMobileSheet(768, 1024, 80, 520)).toBe(false);
  });

  it("wraps arrow, Home and End navigation across enabled menu items", () => {
    expect(nextMenuIndex(-1, 3, "ArrowDown")).toBe(0);
    expect(nextMenuIndex(0, 3, "ArrowDown")).toBe(1);
    expect(nextMenuIndex(2, 3, "ArrowDown")).toBe(0);
    expect(nextMenuIndex(0, 3, "ArrowUp")).toBe(2);
    expect(nextMenuIndex(1, 3, "Home")).toBe(0);
    expect(nextMenuIndex(1, 3, "End")).toBe(2);
    expect(nextMenuIndex(0, 0, "ArrowDown")).toBeNull();
    expect(nextMenuIndex(0, 2, "Tab")).toBeNull();
  });

  it("exposes a menu trigger with expanded state while keeping action content inside the portal menu", () => {
    const closed = renderToStaticMarkup(
      <ActionPopover label="Profile actions">
        <Button size="sm">Edit profile</Button>
      </ActionPopover>,
    );
    expect(closed).toContain('aria-haspopup="menu"');
    expect(closed).toContain('aria-expanded="false"');
    expect(closed).toContain("ui-action-trigger");
    expect(closed).not.toContain('role="menu"');
    const row = renderToStaticMarkup(
      <ActionPopover label="Actions for work" rowActions>
        <Button size="sm">Edit profile</Button>
      </ActionPopover>,
    );
    expect(row).toContain('aria-label="Actions for work"');
    expect(row).toContain('data-icon="actionsMenu"');
    expect(row).toContain("ui-action-trigger");
    expect(row).toContain('aria-haspopup="menu"');
  });
});
