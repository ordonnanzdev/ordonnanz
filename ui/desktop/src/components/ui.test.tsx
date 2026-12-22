import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import {
  Badge,
  Button,
  Dialog,
  EmptyState,
  ErrorBanner,
  Field,
  IconButton,
  InlineCode,
  LiveRegion,
  moveTabSelection,
  Panel,
  ProgressBar,
  SelectField,
  Spinner,
  StatusBadge,
  Switch,
  Tabs,
  TextAreaField,
  TextField,
} from "./ui";
import { DEFAULT_THEME_PREFERENCES, ThemeProvider, resolveAppearance, themeCssVariables } from "../theme";

describe("desktop component kit", () => {
  it("renders accessible form controls with labels, hints and errors", () => {
    const html = renderToStaticMarkup(
      <div>
        <TextField label="Profile name" name="name" hint="Shown in profiles" ltr required />
        <TextField label="Port" name="port" error="Must be a number" />
        <TextAreaField label="Configuration" name="config" ltr />
        <SelectField label="Theme pack" name="pack" defaultValue="midnight">
          <option value="midnight">Midnight</option>
        </SelectField>
        <Field label="Custom" htmlFor="custom">
          <input id="custom" />
        </Field>
        <Switch checked onChange={() => undefined} label="Close to tray" hint="Hide instead of quit" />
      </div>,
    );
    expect(html).toContain('for="field-');
    expect(html).toContain('aria-describedby="field-');
    expect(html).toContain('aria-invalid="true"');
    expect(html).toContain('role="alert"');
    expect(html).toContain('dir="ltr"');
    expect(html).toContain('role="switch"');
    expect(html).toContain('aria-checked="true"');
  });

  it("moves focus and selection with tab navigation keys while leaving modified shortcuts available", () => {
    const calls: string[] = [];
    const tab = (name: string) => ({
      focus: () => calls.push(name + " focus"),
      click: () => calls.push(name + " select"),
    });
    const first = tab("first");
    const second = tab("second");
    const last = tab("last");
    const preventDefault = vi.fn();
    const event = {
      currentTarget: { querySelectorAll: () => [first, second, last] },
      target: second,
      preventDefault,
    };
    vi.stubGlobal("getComputedStyle", () => ({ direction: "ltr" }));
    try {
      moveTabSelection({ ...event, key: "ArrowRight" } as unknown as Parameters<typeof moveTabSelection>[0]);
      moveTabSelection({ ...event, key: "Home" } as unknown as Parameters<typeof moveTabSelection>[0]);
      moveTabSelection({ ...event, key: "End", metaKey: true } as unknown as Parameters<typeof moveTabSelection>[0]);
      expect(calls).toEqual(["last focus", "last select", "first focus", "first select"]);
      expect(preventDefault).toHaveBeenCalledTimes(2);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("renders buttons, icon buttons and status badges without color-only meaning", () => {
    const html = renderToStaticMarkup(
      <div>
        <Button variant="primary" loading>Connecting</Button>
        <Button variant="danger">Disconnect</Button>
        <IconButton label="Refresh" icon={<span>↻</span>} />
        <StatusBadge status="idle" />
        <StatusBadge status="active" />
        <StatusBadge status="unknown" />
        <Badge tone="warning">Unsupported</Badge>
        <Spinner label="Loading profiles" />
      </div>,
    );
    expect(html).toContain('aria-busy="true"');
    expect(html).toContain('aria-label="Refresh"');
    expect(html).toMatch(/ui-status ui-tone--neutral[^>]*>.*<span>idle<\/span>/);
    expect(html).toMatch(/ui-status ui-tone--success[^>]*>.*<span>active<\/span>/);
    expect(html).toMatch(/ui-status ui-tone--warning[^>]*>.*<span>unknown<\/span>/);
    expect(html).toContain('role="status"');
    expect(html).toContain("Loading profiles");
    expect(html).toContain('disabled=""');

    const css = readFileSync(new URL("./ui.css", import.meta.url), "utf8");
    const statusRule = css.slice(css.indexOf(".ui-status {"), css.indexOf(".ui-status__dot"));
    expect(statusRule).toContain("border: 1px dotted");
    expect(statusRule).toContain("background: color-mix");
    expect(statusRule).toContain("color: var(--text)");
    expect(statusRule).toContain("text-transform: uppercase");
    expect(statusRule).toContain("cursor: default");
    expect(css).not.toContain(".ui-badge, .ui-status");
  });

  it("renders panels, tabs, dialogs, errors, progress and empty states with semantic roles", () => {
    const html = renderToStaticMarkup(
      <div>
        <Panel title="Connection" description="Active tunnel" actions={<Button>Refresh</Button>}>
          <p>Body</p>
        </Panel>
        <Tabs
          tabs={[
            { id: "logs", label: "Logs", content: <p>Log content</p> },
            { id: "events", label: "Events", content: <p>Event content</p> },
          ]}
          active="logs"
          onChange={() => undefined}
        />
        <Dialog open title="Confirm disconnect" onClose={() => undefined}>
          <p>This tears down the active route.</p>
        </Dialog>
        <ErrorBanner message="Daemon unavailable" action={<Button size="sm">Retry</Button>} />
        <ProgressBar value={42} label="Speed test" />
        <EmptyState title="No profiles yet" description="Import a share link." action={<Button>Import</Button>} />
        <LiveRegion message="Connected" />
        <InlineCode>vless://…</InlineCode>
      </div>,
    );
    expect(html).toContain('role="tablist"');
    expect(html).toContain('role="tab"');
    expect(html).toContain('aria-selected="true"');
    expect(html).toContain('role="tabpanel"');
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('role="alert"');
    expect(html).toContain('role="progressbar"');
    expect(html).toContain('aria-valuenow="42"');
    expect(html).toContain("No profiles yet");
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain("vless://…");
  });
});

describe("theme provider and appearance runtime foundation", () => {
  it("resolves explicit, pack and system appearances", () => {
    expect(resolveAppearance({ pack: "midnight", appearance: "system" }, false)).toBe("light");
    expect(resolveAppearance({ pack: "daylight", appearance: "system" }, true)).toBe("dark");
    expect(resolveAppearance({ pack: "daylight", appearance: "system" }, false)).toBe("light");
    expect(resolveAppearance({ pack: "midnight", appearance: "light" }, true)).toBe("light");
  });

  it("emits runtime variables and data attributes for every preference", () => {
    const variables = themeCssVariables({
      ...DEFAULT_THEME_PREFERENCES,
      accent: "teal",
      density: "compact",
      motion: "reduced",
      transparency: true,
      fontSize: 16,
      fontFamily: "serif",
    });
    expect(variables["--accent-current"]).toBe("var(--accent-teal)");
    expect(variables["--density-current"]).toBe("var(--density-compact)");
    expect(variables["--motion-current"]).toBe("var(--motion-reduced)");
    expect(variables["--transparency-current"]).toBe("var(--transparency-frost)");
    expect(variables["--ui-font-size"]).toBe("16px");
    expect(variables["--font-current"]).toBe("var(--font-serif)");

    const html = renderToStaticMarkup(
      <ThemeProvider
        initial={{
          pack: "high-contrast",
          appearance: "dark",
          accent: "blue",
          density: "compact",
          motion: "reduced",
          transparency: true,
          fontSize: 18,
          fontFamily: "mono",
        }}
      >
        <p>themed</p>
      </ThemeProvider>,
    );
    expect(html).toContain('data-theme-pack="high-contrast"');
    expect(html).toContain('data-theme="dark"');
    expect(html).toContain('data-accent="blue"');
    expect(html).toContain('data-density="compact"');
    expect(html).toContain('data-motion="reduced"');
    expect(html).toContain('data-transparency="true"');
    expect(html).toContain("--ui-font-size:18px");
  });
});
