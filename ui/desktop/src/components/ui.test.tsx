import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { DesktopLayoutProvider } from "../desktopLayout";
import {
  Badge,
  Button,
  ContextHelp,
  Dialog,
  EmptyState,
  ErrorBanner,
  Field,
  IconButton,
  InlineCode,
  LiveRegion,
  moveTabSelection,
  nextDialogTabIndex,
  Panel,
  ProgressBar,
  SelectField,
  Spinner,
  StatusBadge,
  Switch,
  Tabs,
  TextAreaField,
  TextField,
  Toolbar,
} from "./ui";
import { helpClickShouldToggle, helpFocusShouldOpen } from "./useAnchoredPopover";
import { DIALOG_EXIT_MS, POPOVER_EXIT_MS, reducedMotionActive } from "./motion";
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
    expect(html).toContain('<span class="ui-switch__track" aria-hidden="true"><span class="ui-switch__thumb"></span></span>');
    expect(html).not.toContain("ui-switch__state");
  });

  it.each([
    ["left", true, />On<\/span><button/],
    ["right", false, /<\/button><span class="ui-switch__state" aria-hidden="true">Off<\/span>/],
  ] as const)("shows saved switch labels on the %s", (placement, checked, markup) => {
    vi.stubGlobal("window", {
      localStorage: { getItem: (key: string) => key === "ordonnanz.desktop.switchLabels" ? placement : null },
    });
    try {
      const html = renderToStaticMarkup(
        <DesktopLayoutProvider>
          <Switch checked={checked} onChange={() => undefined} label="Auto-update" />
        </DesktopLayoutProvider>,
      );
      expect(html).toMatch(markup);
      expect(html).toContain(`aria-checked="${checked}"`);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("keeps the visual switch track independent of the touch target and honors reduced motion", () => {
    const css = readFileSync(new URL("./ui.css", import.meta.url), "utf8");
    expect(css).toContain("--switch-track-width: clamp(44px");
    expect(css).toContain("--switch-track-height: clamp(24px");
    expect(css).toContain(".ui-switch__track {");
    expect(css).toContain(".ui-switch__thumb {");
    expect(css).toContain(".ui-switch--on .ui-switch__thumb");
    expect(css).toMatch(/@media \(pointer: coarse\), \(max-width: 720px\) \{\s*\.ui-switch \{ min-inline-size: 48px; min-block-size: 44px; \}/);
    expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\) \{\s*\.ui-switch__track, \.ui-switch__thumb \{ transition: none; \}/);
    const compact = readFileSync(new URL("./compact.css", import.meta.url), "utf8");
    expect(compact).not.toContain(".app-shell[data-layout] .ui-switch { min-inline-size: 48px; min-block-size: 44px; }");
  });

  it("keeps the circled help affordance in Detailed with richer contextual popover text and essential hints inline", () => {
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="detailed">
        <div>
          <Panel title="Connection mode" guidance="Choose how device traffic is captured.">
            <p>Body</p>
          </Panel>
          <TextField label="Endpoint" hint="Use an HTTP or HTTPS address." />
          <TextField label="Required endpoint" hint="Must start with https://" essentialHint />
          <Switch checked onChange={() => undefined} label="Auto refresh" hint="Polls only while this screen is open." />
          <Dialog open title="Import profile" guidance="Paste a share link or JSONC configuration." onClose={() => undefined}>
            <p>Dialog body</p>
          </Dialog>
        </div>
      </DesktopLayoutProvider>,
    );
    expect(html).toContain('aria-label="About Connection mode"');
    expect(html).toContain('aria-label="Help for Endpoint"');
    expect(html).toContain('aria-label="Help for Auto refresh"');
    expect(html).toContain('aria-label="About Import profile"');
    expect(html).toContain("ui-help-popover--detailed");
    expect(html).toContain("Choose how device traffic is captured.");
    expect(html).toContain("Use an HTTP or HTTPS address.");
    expect(html).toContain("Polls only while this screen is open.");
    expect(html).toContain("Paste a share link or JSONC configuration.");
    expect(html).toContain("Must start with https://");
    expect(html).not.toContain('aria-label="Help for Required endpoint"');
  });

  it("explains how the circled help trigger opens by keyboard focus or click in both layouts", () => {
    expect(helpFocusShouldOpen(true, false)).toBe(true);
    expect(helpFocusShouldOpen(true, true)).toBe(false);
    expect(helpFocusShouldOpen(false, false)).toBe(false);
    expect(helpClickShouldToggle(true)).toBe(false);
    expect(helpClickShouldToggle(false)).toBe(true);

    for (const layout of ["compact", "detailed"] as const) {
      const html = renderToStaticMarkup(
        <DesktopLayoutProvider initialLayout={layout}>
          <ContextHelp label="About live traffic">Speed uses session byte counters.</ContextHelp>
        </DesktopLayoutProvider>,
      );
      expect(html).toContain('class="ui-context-help"');
      expect(html).toContain('aria-label="About live traffic"');
      expect(html).toContain('aria-expanded="false"');
      expect(html).toContain("Speed uses session byte counters.");
    }
  });

  it("keeps motion timings bounded, closing transitions consistent and reduced-motion explicit", () => {
    const uiCss = readFileSync(new URL("./ui.css", import.meta.url), "utf8");
    const runtimeCss = readFileSync(new URL("./theme-runtime.css", import.meta.url), "utf8");
    const shellCss = readFileSync(new URL("./shell.css", import.meta.url), "utf8");
    expect(uiCss).toContain("--motion-panel: calc(var(--motion-base) + 40ms)");
    expect(uiCss).toContain("@keyframes ui-dialog-out");
    expect(uiCss).toContain("@keyframes ui-backdrop-out");
    const uiSource = readFileSync(new URL("./ui.tsx", import.meta.url), "utf8");
    expect(uiSource).toContain("DialogExitContext.Provider");
    expect(uiSource).toContain("requestedOpen && !ownerExiting");
    expect(uiSource).toContain("visibleView.children");
    for (const screen of ["ProfilesScreen", "ConnectionScreen", "SubscriptionsPanel", "DiagnosticsScreen", "LogsScreen", "GamingServices", "ConnectionsScreen"]) {
      expect(readFileSync(new URL(`../screens/${screen}.tsx`, import.meta.url), "utf8")).toContain("<DialogPresence");
    }
    expect(uiCss).toContain("@keyframes ui-popover-out");
    expect(uiCss).toContain(".ui-dialog-backdrop[data-closing=\"true\"]");
    expect(uiCss).toContain(".ui-action-popover[data-closing=\"true\"]");
    expect(uiCss).toContain(".ui-tabs__panel:not([hidden]) { animation: ui-panel-in");
    expect(uiCss).toMatch(/@media \(prefers-reduced-motion: reduce\) \{ \*, \*::before, \*::after \{ animation: none !important;/);
    expect(uiCss).not.toContain("animation: all");
    expect(runtimeCss).toContain(".theme-root[data-motion=\"reduced\"]");
    expect(runtimeCss).toMatch(/data-motion="reduced"[\s\S]*animation: none !important;[\s\S]*transition-duration: 0.01ms !important/);
    expect(runtimeCss).toContain(':root[data-window-hidden="true"]');
    expect(runtimeCss).toContain("animation-play-state: paused !important");
    expect(shellCss).toContain(".screen-view");
    expect(shellCss).toContain("animation: ui-screen-in var(--motion-base) var(--motion-ease)");
    expect(readFileSync(new URL("../screens/connection.css", import.meta.url), "utf8"))
      .toContain('theme-root[data-motion="reduced"] .connection-route__packet');
    expect(DIALOG_EXIT_MS).toBeGreaterThanOrEqual(260);
    expect(DIALOG_EXIT_MS).toBeLessThanOrEqual(300);
    expect(POPOVER_EXIT_MS).toBeGreaterThanOrEqual(220);
    expect(POPOVER_EXIT_MS).toBeLessThanOrEqual(260);
  });

  it("detects OS and in-app reduced motion without touching the DOM during SSR", () => {
    expect(reducedMotionActive()).toBe(false);
    vi.stubGlobal("window", { matchMedia: () => ({ matches: true }) });
    vi.stubGlobal("document", {
      documentElement: { dataset: {} },
      querySelector: () => null,
    });
    try {
      expect(reducedMotionActive()).toBe(true);
      vi.stubGlobal("window", { matchMedia: () => ({ matches: false }) });
      vi.stubGlobal("document", {
        documentElement: { dataset: { motion: "reduced" } },
        querySelector: () => null,
      });
      expect(reducedMotionActive()).toBe(true);
      vi.stubGlobal("document", {
        documentElement: { dataset: {} },
        querySelector: (selector: string) => selector.includes('data-motion="reduced"') ? {} : null,
      });
      expect(reducedMotionActive()).toBe(true);
      vi.stubGlobal("document", {
        documentElement: { dataset: {} },
        querySelector: () => null,
      });
      expect(reducedMotionActive()).toBe(false);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("wraps long descriptions, hints, errors and empty-state copy instead of truncating them", () => {
    const long = "This explanatory sentence is deliberately long enough that it must wrap naturally instead of ending in an ellipsis or hiding its end.";
    const html = renderToStaticMarkup(
      <div>
        <Panel title="Long panel" description={long}><p>Body</p></Panel>
        <Panel title="Guidance panel" guidance={long}><p>Body</p></Panel>
        <TextField label="Field" hint={long} />
        <TextField label="Field error" error={long} />
        <Switch checked onChange={() => undefined} label="Switch" hint={long} />
        <EmptyState title="Empty" description={long} />
        <ErrorBanner message={long} />
        <Dialog open title={long} guidance={long} onClose={() => undefined}><p>Dialog body</p></Dialog>
      </div>,
    );
    expect(html.match(new RegExp(long, "g"))?.length ?? 0).toBeGreaterThanOrEqual(6);
    expect(html).not.toContain("…");
  });

  it("uses modern borderless underline tabs and tonal filter chips across shared controls", () => {
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider>
        <Tabs
          ariaLabel="Network Testing"
          active="connection"
          keepMounted
          onChange={() => undefined}
          tabs={[
            { id: "connection", icon: "activity", label: "Connection tests", content: <p>Connection panel</p> },
            { id: "route", icon: "route", label: "Route trace", content: <p>Route panel</p> },
          ]}
        />
      </DesktopLayoutProvider>,
    );
    expect(html).toContain('role="tablist" aria-label="Network Testing" aria-orientation="horizontal"');
    expect(html).toContain('class="ui-tabs__list"');
    expect(html).toContain('class="ui-tabs__tab ui-tabs__tab--active"');
    expect(html).toContain('data-icon="activity"');
    expect(html).toContain('data-icon="route"');
    expect(html).toContain("Connection panel");
    expect(html).toContain("Route panel");
    expect(html).toMatch(/role="tabpanel"[^>]*hidden=""/);

    const css = readFileSync(new URL("./ui.css", import.meta.url), "utf8");
    expect(css).toContain(".ui-tabs__list {");
    expect(css).toContain(".ui-tabs__tab {");
    expect(css).toContain(".ui-tabs__tab::after");
    expect(css).toContain("background: var(--link)");
    expect(css).toContain(".ui-segmented {");
    expect(css).toContain(".ui-segmented > button {");
    expect(css).toContain("flex-wrap: wrap");
    expect(css).toContain("white-space: normal");
    expect(css).toContain("overflow-wrap: anywhere");
    expect(css).toContain('.ui-segmented > button[aria-pressed="true"]');
    expect(css).toContain("border-radius: var(--radius-pill)");
    expect(css).toMatch(/@media \(max-width: 720px\), \(pointer: coarse\) \{\s*\.ui-tabs__list:not\(\[aria-orientation="vertical"\]\), \.ui-segmented \{ inline-size: 100%; \}/);
    expect(css).toContain("min-block-size: 44px");
    expect(css).not.toMatch(/\.ui-tabs__list \{[^}]*border: 1px solid/);
    expect(css).toContain(".ui-tabs--vertical .ui-tabs__tab::after { content: none; }");
    expect(css).toContain(".ui-tabs--vertical .ui-tabs__rail { position: sticky; inset-block-start: var(--space-4); max-block-size: calc(100vh - var(--space-8)); overflow-y: auto; padding-block: var(--space-1); border: 0; border-radius: 0; background: transparent; box-shadow: none; scrollbar-width: thin; }");
    const compactCss = readFileSync(new URL("./compact.css", import.meta.url), "utf8");
    expect(compactCss).not.toContain(".ui-tabs__tab { min-block-size: 34px");
    const editorCss = readFileSync(new URL("../screens/editor.css", import.meta.url), "utf8");
    expect(editorCss).not.toContain(".profile-editor__modes");
  });

  it("renders grouped vertical section tabs with a mobile selector and vertical keyboard navigation", () => {
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider>
        <Tabs
          ariaLabel="Settings sections"
          active="appearance"
          onChange={() => undefined}
          orientation="vertical"
          keepMounted
          tabs={[
            { id: "appearance", label: "Appearance", group: "Interface", content: <p>Appearance panel</p> },
            { id: "backup", label: "Backup", group: "Security", content: <p>Backup panel</p> },
          ]}
        />
      </DesktopLayoutProvider>,
    );
    expect(html).toContain('aria-orientation="vertical"');
    expect(html).toContain("ui-tabs--vertical");
    expect(html).toContain("Interface");
    expect(html).toContain("Security");
    expect(html).toContain('aria-label="Settings sections selector"');
    expect(html).toContain('role="tab"');
    expect(html).toContain('aria-selected="true"');
    const css = readFileSync(new URL("./ui.css", import.meta.url), "utf8");
    expect(css).toMatch(/@media \(max-width: 900px\) \{[\s\S]*?\.ui-tabs--vertical \.ui-tabs__body \{ display: flex; flex-direction: column; align-items: stretch;/);
    expect(css).toContain(".ui-tabs--vertical .ui-tabs__panels { inline-size: 100%; }");

    const calls: string[] = [];
    const makeTab = (name: string, disabled = false) => ({
      disabled,
      focus: () => calls.push(`${name} focus`),
      click: () => calls.push(`${name} click`),
    });
    const first = makeTab("first");
    const second = makeTab("second");
    const third = makeTab("third");
    const event = {
      key: "ArrowDown",
      altKey: false,
      ctrlKey: false,
      metaKey: false,
      shiftKey: false,
      defaultPrevented: false,
      currentTarget: {
        getAttribute: (name: string) => name === "aria-orientation" ? "vertical" : null,
        querySelectorAll: () => [first, second, third],
      },
      target: second,
      preventDefault: vi.fn(),
    };
    vi.stubGlobal("getComputedStyle", () => ({ direction: "ltr" }));
    try {
      moveTabSelection({ ...event, key: "ArrowDown" } as unknown as Parameters<typeof moveTabSelection>[0]);
      moveTabSelection({ ...event, key: "ArrowUp" } as unknown as Parameters<typeof moveTabSelection>[0]);
      moveTabSelection({ ...event, key: "Home" } as unknown as Parameters<typeof moveTabSelection>[0]);
      expect(calls).toEqual(["third focus", "third click", "first focus", "first click", "first focus", "first click"]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("cycles keyboard focus inside dialogs and marks open dialogs as modal", () => {
    expect(nextDialogTabIndex(-1, 3, false)).toBe(0);
    expect(nextDialogTabIndex(-1, 3, true)).toBe(2);
    expect(nextDialogTabIndex(2, 3, false)).toBe(0);
    expect(nextDialogTabIndex(0, 3, true)).toBe(2);
    expect(nextDialogTabIndex(0, 0, false)).toBe(-1);
    const html = renderToStaticMarkup(
      <Dialog open title="Confirm disconnect" onClose={() => undefined}>
        <p>This tears down the active route.</p>
      </Dialog>,
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('data-ui-dialog=""');
    expect(html).toContain('aria-label="Close dialog"');
    expect(html).toContain('class="ui-dialog__heading"');
    expect(html).not.toContain('class="ui-dialog__heading ui-help-row"');
  });

  it("renders shared toolbar context leading and actions trailing", () => {
    const html = renderToStaticMarkup(
      <Toolbar label="Testing actions" actions={<Button variant="primary">Run</Button>}>
        <p>Ready</p>
      </Toolbar>,
    );
    expect(html).toContain('class="ui-toolbar"');
    expect(html).toContain('aria-label="Testing actions"');
    expect(html).toContain('class="ui-toolbar__leading"');
    expect(html).toContain('class="ui-toolbar__actions ui-actions-end"');
  });

  it("links textarea and select errors and essential hints to the control", () => {
    const html = renderToStaticMarkup(
      <div>
        <TextAreaField label="Configuration" error="Invalid JSON" />
        <SelectField label="Mode" error="Choose a mode"><option value="">Select</option></SelectField>
        <SelectField label="Required mode" hint="Keep this value" essentialHint><option value="">Select</option></SelectField>
      </div>,
    );
    expect(html).toMatch(/<textarea[^>]*aria-invalid="true"[^>]*aria-describedby="[^"]*-error"/);
    expect(html).toMatch(/<select[^>]*aria-invalid="true"[^>]*aria-describedby="[^"]*-error"/);
    expect(html).toMatch(/<select[^>]*aria-describedby="[^"]*-hint"/);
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
