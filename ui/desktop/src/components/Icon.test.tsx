import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Icon } from "./Icon";
import { COMPACT_NAV_GROUPS, NAV_GROUPS } from "../navigation";

describe("shared outline icon system", () => {
  it("renders decorative currentColor outline SVG icons", () => {
    const html = renderToStaticMarkup(<Icon name="shieldCheck" size={20} className="example" />);
    expect(html).toContain('data-icon="shieldCheck"');
    expect(html).toContain('class="ui-icon example"');
    expect(html).toContain('width="20"');
    expect(html).toContain('height="20"');
    expect(html).toContain('viewBox="0 0 24 24"');
    expect(html).toContain('fill="none"');
    expect(html).toContain('stroke="currentColor"');
    expect(html).toContain('stroke-linecap="round"');
    expect(html).toContain('stroke-linejoin="round"');
    expect(html).toContain('aria-hidden="true"');
    expect(html).toContain('focusable="false"');
  });

  it("gives every navigation destination a distinct outline icon and no Unicode glyph", () => {
    const screens = NAV_GROUPS.flatMap((group) => group.screens);
    const icons = screens.map((screen) => screen.icon);
    expect(new Set(icons).size).toBe(icons.length);
    expect(screens.every((screen) => screen.icon.length > 0)).toBe(true);
    expect(renderToStaticMarkup(<Icon name="route" />)).toContain("<path");
    expect(renderToStaticMarkup(<Icon name="actionsMenu" />)).toContain('data-icon="actionsMenu"');
    expect(renderToStaticMarkup(<Icon name="actionsMenu" />)).toContain("<path");
    expect(renderToStaticMarkup(<Icon name="panelLeftClose" />)).toContain('data-icon="panelLeftClose"');
    expect(renderToStaticMarkup(<Icon name="panelLeftOpen" />)).toContain('data-icon="panelLeftOpen"');
    const compactScreens = COMPACT_NAV_GROUPS.flatMap((group) => group.screens);
    expect(compactScreens.every((screen) => screen.icon === "globe" || icons.includes(screen.icon))).toBe(true);
    expect(compactScreens.map((screen) => screen.icon)).toContain("globe");
  });
});
