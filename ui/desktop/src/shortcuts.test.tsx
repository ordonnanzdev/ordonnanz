import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NAV_GROUPS, SCREENS, SCREEN_IDS, screenById } from "./navigation";
import { ShortcutsHelpDialog } from "./components/ShortcutsHelpDialog";
import { AppShell } from "./components/AppShell";
import {
  SHORTCUT_ACTIONS,
  ShortcutsProvider,
  defaultShortcutBindings,
  defaultShortcutSettings,
  desktopNavigationTarget,
  filterShortcutActions,
  findShortcutAction,
  findShortcutConflicts,
  formatAriaKeyshortcuts,
  formatShortcut,
  isShortcutEditableTarget,
  normalizeShortcutBinding,
  resolveShortcutBindings,
  shortcutActionForTarget,
  shortcutChordFromEvent,
  shortcutDirectorySections,
} from "./shortcuts";
import {
  assignElementHintKeys,
  describeElementHintTarget,
  elementHintKeys,
  executeShortcutEffect,
  openElementHints,
} from "./shortcutEffects";

const LINUX_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("desktop shortcut catalog and chord grammar", () => {
  it("places logs under System and numbers navigation shortcuts in sidebar order", () => {
    expect(NAV_GROUPS.find((group) => group.id === "system")?.screens[1]?.id).toBe("logs");
    const navigationActions = SHORTCUT_ACTIONS.filter(({ id }) => id.startsWith("desktop.nav."));
    expect(navigationActions.map(({ id }) => id)).toEqual(SCREENS.map(({ id }) => `desktop.nav.${id}`));
    for (const [platform, modifier] of [["macos", "meta"], ["linux", "ctrl"], ["windows", "ctrl"]] as const) {
      const bindings = defaultShortcutBindings(platform);
      SCREENS.slice(0, 8).forEach(({ id }, index) => {
        expect(bindings[`desktop.nav.${id}`]).toBe(`${modifier}+${index + 1}`);
      });
    }
  });

  it("focuses the Test panel from Connection with 2", () => {
    const bindings = resolveShortcutBindings(undefined, "linux");
    expect(findShortcutAction(bindings, "2", "page", "connection", "linux")).toMatchObject({
      target: "connection.profile-test",
      effect: "section",
    });
  });

  it("uses the active Network Testing tab to find shortcuts with a shared key", () => {
    const bindings = resolveShortcutBindings(undefined, "linux");
    expect(findShortcutAction(bindings, "t", "page", "route-tester", "linux", "connection")?.id).toBe("page.testing.run");
    expect(findShortcutAction(bindings, "t", "page", "route-tester", "linux", "route")?.id).toBe("page.route-tester.run");
    expect(findShortcutAction(bindings, "u", "page", "route-tester", "linux", "route")).toBeNull();
    expect(findShortcutAction(bindings, "8", "page", "route-tester", "linux", "route")?.target).toBe("network-testing.connection");
    expect(shortcutDirectorySections("route-tester", "linux")[0]?.title).toBe("Network Testing");
  });

  it("has unique ids and covers every navigation screen", () => {
    const ids = SHORTCUT_ACTIONS.map((action) => action.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const screenId of [
      "connection",
      "profiles",
      "logs",
      "connections",
      "gaming",
      "routing",
      "routing-system",
      "route-tester",
      "core",
      "settings",
      "monitoring",
      "onboarding",
      "diagnostics",
    ]) {
      expect(desktopNavigationTarget(`desktop.nav.${screenId}`)).toBe(screenId);
    }
    expect(desktopNavigationTarget("desktop.help")).toBeNull();
    for (const platform of ["macos", "linux", "windows", "other"] as const) {
      const bindings = defaultShortcutBindings(platform);
      expect(Object.keys(bindings)).toHaveLength(SHORTCUT_ACTIONS.length);
      for (const action of SHORTCUT_ACTIONS) {
        expect(bindings[action.id], `${platform} ${action.id}`).not.toBe("");
      }
      expect(findShortcutConflicts(bindings, platform), platform).toEqual([]);
    }
    expect(defaultShortcutBindings("macos")["desktop.nav.connection"]).toBe("meta+1");
    expect(defaultShortcutBindings("macos")["desktop.nav.settings"]).toBe("meta+,");
    expect(defaultShortcutBindings("macos")["desktop.connection.toggle"]).toBe("shift+meta+c");
    expect(defaultShortcutBindings("linux")["desktop.nav.connection"]).toBe("ctrl+1");
    expect(defaultShortcutBindings("windows")["desktop.nav.settings"]).toBe("ctrl+,");
    expect(defaultShortcutBindings("macos")["tui.quit"]).toBe("q");
    const fresh = defaultShortcutSettings();
    expect(fresh.bindings).toEqual({});
    expect(fresh.enabled).toBe(true);
    expect(fresh.show_hints).toBe(true);
    expect(fresh.vim_keys).toBe(true);
    expect(defaultShortcutBindings("macos")["tui.vim.down"]).toBe("j");
    expect(defaultShortcutBindings("linux")["tui.vim.up"]).toBe("k");
    expect(defaultShortcutBindings("windows")["tui.vim.prev-tab"]).toBe("h");
    expect(defaultShortcutBindings("windows")["tui.vim.next-tab"]).toBe("l");
    expect(defaultShortcutBindings("linux")["tui.vim.top"]).toBe("g");
    expect(defaultShortcutBindings("linux")["tui.vim.bottom"]).toBe("shift+g");
  });

  it("uses the Routing Core tab to choose DNS or routing actions", () => {
    const bindings = resolveShortcutBindings(undefined, "linux");
    expect(findShortcutAction(bindings, "1", "page", "routing", "linux", "rules")?.id).toBe("page.routing.bypass");
    expect(findShortcutAction(bindings, "1", "page", "routing", "linux", "dns")?.id).toBe("page.dns.resolvers");
    expect(findShortcutAction(bindings, "8", "page", "routing", "linux", "dns")?.target).toBe("routing.tab-policy");
  });

  it("normalizes stored bindings to canonical modifier order and rejects malformed chords", () => {
    expect(normalizeShortcutBinding("Ctrl+Shift+C")).toBe("ctrl+shift+c");
    expect(normalizeShortcutBinding("shift+ctrl+k")).toBe("ctrl+shift+k");
    expect(normalizeShortcutBinding(" Alt + 1 ")).toBe("alt+1");
    expect(normalizeShortcutBinding("?")).toBe("?");
    expect(normalizeShortcutBinding("f1")).toBe("f1");
    expect(normalizeShortcutBinding("")).toBe("");
    expect(normalizeShortcutBinding("   ")).toBe("");
    for (const invalid of [
      "ctrl++k",
      "+k",
      "ctrl+",
      "ctrl+ctrl+k",
      "ctrl+unknown",
      "ctrl+aa",
      "ctrl+?+",
      "control+k",
    ]) {
      expect(normalizeShortcutBinding(invalid), invalid).toBeNull();
    }
  });

  it("derives canonical chords from keyboard events including macOS Option digits", () => {
    const base = { ctrlKey: false, altKey: false, shiftKey: false, metaKey: false };
    expect(shortcutChordFromEvent({ ...base, key: "1", code: "Digit1", altKey: true })).toBe("alt+1");
    expect(shortcutChordFromEvent({ ...base, key: "¡", code: "Digit1", altKey: true })).toBe("alt+1");
    expect(shortcutChordFromEvent({ ...base, key: "C", code: "KeyC", ctrlKey: true, shiftKey: true })).toBe("ctrl+shift+c");
    expect(shortcutChordFromEvent({ ...base, key: "?", code: "Slash", shiftKey: true })).toBe("?");
    expect(shortcutChordFromEvent({ ...base, key: "Tab", code: "Tab", shiftKey: true })).toBe("shift+tab");
    expect(shortcutChordFromEvent({ ...base, key: "ArrowUp", code: "ArrowUp" })).toBe("up");
    expect(shortcutChordFromEvent({ ...base, key: " " , code: "Space" })).toBe("space");
    expect(shortcutChordFromEvent({ ...base, key: "F1", code: "F1" })).toBe("f1");
    expect(shortcutChordFromEvent({ ...base, key: "Control", code: "ControlLeft", ctrlKey: true })).toBeNull();
    expect(shortcutChordFromEvent({ ...base, key: "q", code: "KeyQ", isComposing: true })).toBeNull();
  });

  it("matches desktop actions, applies per-OS defaults and reports conflicts", () => {
    const defaults = resolveShortcutBindings(undefined, "linux");
    expect(findShortcutAction(defaults, "f1", "desktop")?.id).toBe("desktop.help");
    expect(findShortcutAction(defaults, "f1", "terminal")).toBeNull();
    expect(findShortcutAction(defaults, "q", "terminal")?.id).toBe("tui.quit");
    expect(findShortcutAction(defaults, "q", "desktop")).toBeNull();
    expect(findShortcutAction(defaults, "ctrl+1", "desktop")?.id).toBe("desktop.nav.connection");
    expect(findShortcutAction(defaults, "ctrl+shift+c", "desktop")?.id).toBe("desktop.connection.toggle");
    expect(findShortcutAction(defaults, "meta+1", "desktop")).toBeNull();
    expect(findShortcutAction(defaults, "j", "terminal")?.id).toBe("tui.vim.down");
    expect(findShortcutAction(defaults, "k", "terminal")?.id).toBe("tui.vim.up");
    expect(findShortcutAction(defaults, "h", "terminal")?.id).toBe("tui.vim.prev-tab");
    expect(findShortcutAction(defaults, "l", "terminal")?.id).toBe("tui.vim.next-tab");
    expect(findShortcutAction(defaults, "g", "terminal")?.id).toBe("tui.vim.top");
    expect(findShortcutAction(defaults, "shift+g", "terminal")?.id).toBe("tui.vim.bottom");
    expect(findShortcutAction(defaults, "j", "desktop")).toBeNull();

    const macos = resolveShortcutBindings({ bindings: { "desktop.help": "f3" } }, "macos");
    expect(macos["desktop.help"]).toBe("f3");
    expect(macos["desktop.nav.connection"]).toBe("meta+1");
    expect(macos["desktop.nav.settings"]).toBe("meta+,");
    expect(macos["desktop.connection.toggle"]).toBe("shift+meta+c");
    expect(findShortcutAction(macos, "meta+1", "desktop")?.id).toBe("desktop.nav.connection");
    expect(findShortcutAction(macos, "shift+meta+c", "desktop")?.id).toBe("desktop.connection.toggle");
    expect(findShortcutConflicts(macos)).toEqual([]);

    const custom = resolveShortcutBindings(
      {
        bindings: {
          "desktop.help": "f3",
          "tui.quit": "",
          "desktop.nav.core": "ctrl+1",
          "unknown.action": "ctrl+k",
        },
      },
      "linux",
    );
    expect(custom["desktop.help"]).toBe("f3");
    expect(custom["tui.quit"]).toBe("");
    expect(custom["desktop.nav.connection"]).toBe("ctrl+1");
    expect(findShortcutAction(custom, "q", "terminal")).toBeNull();
    const conflicts = findShortcutConflicts(custom);
    expect(conflicts).toHaveLength(1);
    expect(conflicts[0].binding).toBe("ctrl+1");
    expect(conflicts[0].actions.map((action) => action.id)).toEqual([
      "desktop.nav.connection",
      "desktop.nav.core",
    ]);
    expect(findShortcutConflicts(defaults)).toEqual([]);
  });

  it("formats shortcut labels for each operating system", () => {
    expect(formatShortcut("ctrl+shift+c", "linux")).toBe("Ctrl+Shift+C");
    expect(formatShortcut("alt+1", "windows")).toBe("Alt+1");
    expect(formatShortcut("ctrl+1", "windows")).toBe("Ctrl+1");
    expect(formatShortcut("meta+1", "macos")).toBe("⌘1");
    expect(formatShortcut("meta+,", "macos")).toBe("⌘,");
    expect(formatShortcut("shift+meta+c", "macos")).toBe("⇧⌘C");
    expect(formatShortcut("shift+meta+m", "macos")).toBe("⇧⌘M");
    expect(formatShortcut("f1", "macos")).toBe("F1");
    expect(formatShortcut("?", "macos")).toBe("?");
    expect(formatShortcut("pageup", "linux")).toBe("PgUp");
    expect(formatShortcut("", "macos")).toBe("Not set");
  });

  it("formats ARIA keyshortcuts and element hint labels", () => {
    expect(formatAriaKeyshortcuts("ctrl+shift+c")).toBe("Control+Shift+C");
    expect(formatAriaKeyshortcuts("meta+1")).toBe("Meta+1");
    expect(formatAriaKeyshortcuts("shift+g")).toBe("Shift+G");
    expect(formatAriaKeyshortcuts("?")).toBe("?");
    expect(formatAriaKeyshortcuts("f1")).toBe("F1");
    expect(formatAriaKeyshortcuts("pageup")).toBe("PageUp");
    expect(formatAriaKeyshortcuts("")).toBe("");
    const keys = elementHintKeys(62);
    expect(keys).toHaveLength(62);
    expect(new Set(keys).size).toBe(62);
    const assigned = assignElementHintKeys(["Connect", "Refresh"]);
    expect(assigned.map((entry) => entry.label)).toEqual(["Connect", "Refresh"]);
    expect(assigned[0].key).not.toBe(assigned[1].key);
    expect(
      describeElementHintTarget({
        getAttribute: (name) =>
          name === "aria-label" ? " Search profiles " : null,
        textContent: "ignored",
      }),
    ).toBe("Search profiles");
    expect(
      describeElementHintTarget({
        getAttribute: () => null,
        textContent: "  Connect   now ",
      }),
    ).toBe("Connect now");
  });

  it("executes page shortcut effects with dialog containment", () => {
    const calls: string[] = [];
    const makeTarget = (id: string) => ({
      disabled: false,
      getAttribute: (name: string) => (name === "aria-disabled" ? null : null),
      hasAttribute: (name: string) => name !== "tabindex",
      setAttribute: (name: string) => calls.push(`${id}:set:${name}`),
      click: () => calls.push(`${id}:click`),
      focus: () => calls.push(`${id}:focus`),
      scrollIntoView: () => calls.push(`${id}:scroll`),
      classList: { add: (token: string) => calls.push(`${id}:class:${token}`) },
    });
    const inside = makeTarget("inside");
    const outside = makeTarget("outside");
    const dialog = { contains: (element: unknown) => element === inside };
    let dialogOpen = false;
    const doc = {
      querySelector: (selector: string) => {
        if (selector.includes("aria-modal")) return dialogOpen ? dialog : null;
        if (selector.includes('data-shortcut="inside"')) return inside;
        if (selector.includes('data-shortcut="outside"')) return outside;
        return null;
      },
    };
    expect(executeShortcutEffect({ target: "outside", effect: "click" }, doc)).toBe(true);
    expect(calls).toContain("outside:click");
    dialogOpen = true;
    expect(executeShortcutEffect({ target: "outside", effect: "click" }, doc)).toBe(false);
    expect(executeShortcutEffect({ target: "inside", effect: "focus" }, doc)).toBe(true);
    expect(calls).toContain("inside:focus");
    expect(executeShortcutEffect({ target: "inside", effect: "section" }, doc)).toBe(true);
    expect(calls).toContain("inside:set:tabindex");
    expect(calls).toContain("inside:class:shortcut-target-flash");
    expect(executeShortcutEffect({ target: "missing", effect: "click" }, doc)).toBe(false);
  });

  it("focuses the visible shortcut target before activating it in the topmost dialog", () => {
    const calls: string[] = [];
    const background = { click: vi.fn() };
    const hidden = { click: vi.fn(), getClientRects: () => ({ length: 0 }) };
    const visible = {
      focus: () => calls.push("focus"),
      click: () => calls.push("click"),
    };
    const editor = { contains: () => false };
    const confirmation = { contains: (element: unknown) => element === visible || element === hidden };
    const doc = {
      querySelector: () => null,
      querySelectorAll: (selector: string) => selector.includes("aria-modal")
        ? [editor, confirmation]
        : selector.includes('"confirm"') ? [background, hidden, visible] : [background, hidden],
    };

    expect(executeShortcutEffect({ target: "confirm" }, doc)).toBe(true);
    expect(calls).toEqual(["focus", "click"]);
    expect(executeShortcutEffect({ target: "background" }, doc)).toBe(false);
    expect(background.click).not.toHaveBeenCalled();
    expect(hidden.click).not.toHaveBeenCalled();
  });

  it("restores existing ARIA shortcuts and clears temporary hints when hint mode ends", () => {
    const attributes = Array.from({ length: 80 }, () => new Map<string, string>());
    attributes[0].set("aria-keyshortcuts", "Control+1");
    const targets = attributes.map((attrs) => ({
      getAttribute: (name: string) => attrs.get(name) ?? null,
      setAttribute: (name: string, value: string) => attrs.set(name, value),
      removeAttribute: (name: string) => attrs.delete(name),
    }));
    const close = openElementHints({
      querySelector: () => null,
      querySelectorAll: () => targets,
      body: { appendChild: vi.fn() },
      createElement: () => ({}),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });

    const assigned = attributes.flatMap((attrs) => attrs.get("data-element-hint") ?? []);
    expect(assigned).toEqual(elementHintKeys(targets.length));
    close();
    expect(attributes[0].get("aria-keyshortcuts")).toBe("Control+1");
    expect(attributes.slice(1).every((attrs) => attrs.size === 0)).toBe(true);
    expect(attributes[0].has("data-element-hint")).toBe(false);
  });

  it("builds the complete searchable shortcut directory", () => {
    const sections = shortcutDirectorySections();
    expect(sections.map((section) => section.title)).toContain("Desktop app");
    expect(sections.map((section) => section.title)).toContain(
      "Terminal dashboard (ordonnanz tui)",
    );
    const bindings = resolveShortcutBindings(undefined, "linux");
    const desktop = sections.find((section) => section.kind === "global");
    expect(desktop).toBeDefined();
    const desktopActions = desktop?.groups.flatMap((group) => group.actions) ?? [];
    expect(
      filterShortcutActions(desktopActions, "show keyboard shortcuts", bindings, "linux").map(
        (action) => action.id,
      ),
    ).toEqual(["desktop.help"]);
    expect(
      filterShortcutActions(desktopActions, "Ctrl+Shift+C", bindings, "linux").map(
        (action) => action.id,
      ),
    ).toEqual(["desktop.connection.toggle"]);
    expect(
      filterShortcutActions(desktopActions, "connection Ctrl+Shift+C", bindings, "linux")
        .map((action) => action.id),
    ).toEqual(["desktop.connection.toggle"]);
    expect(filterShortcutActions(desktopActions, "zzz-no-match", bindings, "linux")).toEqual([]);
    const terminal = sections.find((section) => section.kind === "terminal");
    const terminalActions = terminal?.groups.flatMap((group) => group.actions) ?? [];
    expect(terminalActions.some((action) => action.id === "tui.vim.down")).toBe(true);
    expect(shortcutActionForTarget("no-such-target")).toBeNull();
  });

  it("lists every screen and searchable action on each platform", () => {
    for (const platform of ["macos", "linux", "windows", "other"] as const) {
      const sections = shortcutDirectorySections(undefined, platform);
      for (const screenId of SCREEN_IDS) {
        expect(
          sections.some((section) => section.kind === "page" && section.screen === screenId),
          `${platform} ${screenId}`,
        ).toBe(true);
      }
      const bindings = defaultShortcutBindings(platform);
      for (const section of sections) {
        expect(section.groups.length, `${platform} ${section.id}`).toBeGreaterThan(0);
        const actions = section.groups.flatMap((group) => group.actions);
        expect(actions.length, `${platform} ${section.id}`).toBeGreaterThan(0);
        expect(
          filterShortcutActions(actions, section.title, bindings, platform, section.title),
          `${platform} search ${section.title}`,
        ).toHaveLength(actions.length);
        for (const action of actions) {
          expect(action.label, action.id).not.toBe("");
          expect(action.description, action.id).not.toBe("");
          if (action.scope === "page") expect(action.target, action.id).toBeTruthy();
          expect(
            filterShortcutActions(actions, action.label, bindings, platform, section.title).some(
              (match) => match.id === action.id,
            ),
            `${platform} search ${action.id}`,
          ).toBe(true);
          expect(formatShortcut(bindings[action.id] ?? "", platform), action.id).not.toBe("Not set");
        }
      }
    }
  });

  it("scopes page shortcuts per screen and resolves every page action default", () => {
    const connection = shortcutDirectorySections().find(
      (section) => section.kind === "page" && section.screen === "connection",
    );
    expect(connection?.title).toBe("Connection");
    const connectionActions = connection?.groups.flatMap((group) => group.actions) ?? [];
    expect(connectionActions.length).toBeGreaterThan(15);
    expect(connectionActions.some((action) => action.id === "page.connection.power")).toBe(true);
    expect(connectionActions.some((action) => action.id === "page.connection.test-dns")).toBe(true);
    expect(shortcutActionForTarget("connection.power")?.id).toBe("page.connection.power");
    const profiles = shortcutDirectorySections().find(
      (section) => section.kind === "page" && section.screen === "profiles",
    );
    expect(profiles?.title).toBe("Profiles");
    expect(
      profiles?.groups.flatMap((group) => group.actions).some(
        (action) => action.id === "page.profiles.editor-save",
      ),
    ).toBe(true);
    for (const platform of ["macos", "linux", "windows", "other"] as const) {
      const bindings = defaultShortcutBindings(platform);
      for (const action of [
        ...connectionActions,
        ...(profiles?.groups.flatMap((group) => group.actions) ?? []),
      ]) {
        expect(bindings[action.id], `${platform} ${action.id}`).not.toBe("");
      }
      expect(findShortcutConflicts(bindings, platform), platform).toEqual([]);
    }
    const bindings = resolveShortcutBindings(
      { bindings: { "page.connection.refresh": "c", "page.profiles.groups": "d" } },
      "linux",
    );
    const conflicts = findShortcutConflicts(bindings);
    expect(conflicts).toHaveLength(1);
    expect(conflicts[0].binding).toBe("c");
    expect(conflicts[0].actions.map((action) => action.id).sort()).toEqual([
      "page.connection.power",
      "page.connection.refresh",
    ]);
    expect(
      findShortcutAction(bindings, "c", "page", "connection")?.id,
    ).toBe("page.connection.power");
    expect(findShortcutAction(bindings, "d", "page", "profiles")?.id).toBe(
      "page.profiles.groups",
    );
    expect(
      filterShortcutActions(connectionActions, "connection mode", bindings, "linux")
        .map((action) => action.id),
    ).toContain("page.connection.mode");
  });

  it("shows platform-specific shortcuts only on their matching host platform", () => {
    const actionsFor = (screen: "connection" | "onboarding" | "settings", platform: "macos" | "linux" | "windows") =>
      shortcutDirectorySections(undefined, platform)
        .find((section) => section.screen === screen)
        ?.groups.flatMap((group) => group.actions)
        .map((action) => action.id) ?? [];
    const linuxConnection = actionsFor("connection", "linux");
    const macConnection = actionsFor("connection", "macos");
    expect(macConnection).toContain("page.connection.native-system");
    expect(linuxConnection).not.toContain("page.connection.native-system");
    const linuxOnboarding = actionsFor("onboarding", "linux");
    const macOnboarding = actionsFor("onboarding", "macos");
    expect(linuxOnboarding).toContain("page.onboarding.linux");
    expect(linuxOnboarding).not.toContain("page.onboarding.native");
    expect(macOnboarding).toContain("page.onboarding.native");
    expect(macOnboarding).not.toContain("page.onboarding.linux");
    const windowsSettings = actionsFor("settings", "windows");
    expect(windowsSettings).not.toContain("page.settings.tab-native-surfaces");
    expect(windowsSettings).not.toContain("page.settings.tab-linux");
    expect(actionsFor("settings", "macos")).toContain("page.settings.tab-native-surfaces");
    expect(actionsFor("settings", "linux")).toContain("page.settings.tab-linux");
    const bindings = defaultShortcutBindings("macos");
    expect(findShortcutAction(bindings, "s", "page", "connection", "macos")?.id).toBe(
      "page.connection.native-system",
    );
    expect(findShortcutAction(bindings, "s", "page", "connection", "linux")).toBeNull();
  });

  it("ignores global shortcuts while typing or capturing a binding", () => {
    expect(isShortcutEditableTarget(null)).toBe(false);
    expect(isShortcutEditableTarget({ tagName: "INPUT" })).toBe(true);
    expect(isShortcutEditableTarget({ tagName: "div", isContentEditable: true })).toBe(true);
    expect(
      isShortcutEditableTarget({
        closest: (selector: string) => (selector.includes("data-shortcut-capture") ? {} : null),
      }),
    ).toBe(true);
    expect(isShortcutEditableTarget({ tagName: "BUTTON", closest: () => null })).toBe(false);
    expect(
      isShortcutEditableTarget({
        tagName: "SELECT",
        closest: () => ({ matches: (selector: string) => selector === "select[data-ui-tab-picker]" }),
      }),
    ).toBe(false);
    expect(
      isShortcutEditableTarget({
        tagName: "SELECT",
        closest: () => ({ matches: () => false }),
      }),
    ).toBe(true);
  });

  it("renders nav hints from context and hides them when shortcuts are disabled", () => {
    const bindings = resolveShortcutBindings(undefined, "linux");
    const html = renderToStaticMarkup(
      <ShortcutsProvider
        value={{
          settings: { enabled: true, show_hints: true, vim_keys: true, bindings: {} },
          bindings,
          setShortcuts: () => undefined,
          helpOpen: false,
          setHelpOpen: () => undefined,
        }}
      >
        <AppShell active="connection" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </ShortcutsProvider>,
    );
    expect(html).toContain('class="app-nav-item__key"');
    expect(html).not.toContain("Page shortcuts");
    expect(html).toContain('aria-keyshortcuts="Control+1"');
    expect(html).toContain('aria-keyshortcuts="F1"');
    expect(html).toContain("Ctrl+1");
    expect(html).toContain("Ctrl+,");
    const hidden = renderToStaticMarkup(
      <ShortcutsProvider
        value={{
          settings: { enabled: true, show_hints: false, vim_keys: true, bindings: {} },
          bindings,
          setShortcuts: () => undefined,
          helpOpen: false,
          setHelpOpen: () => undefined,
        }}
      >
        <AppShell active="connection" onNavigate={() => undefined}>
          <p>Body</p>
        </AppShell>
      </ShortcutsProvider>,
    );
    expect(hidden).not.toContain('class="app-nav-item__key"');
  });

  it("renders the shortcut help overlay with active bindings", () => {
    vi.stubGlobal("navigator", { userAgent: LINUX_USER_AGENT });
    const html = renderToStaticMarkup(
      <ShortcutsHelpDialog
        open
        bindings={resolveShortcutBindings(
          { bindings: { "desktop.help": "f3", "tui.quit": "" } },
          "linux",
        )}
        currentScreen="connection"
        onClose={() => undefined}
        onOpenSettings={() => undefined}
      />,
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain("Keyboard shortcuts");
    expect(html).toContain("F3");
    expect(html).toContain("Ctrl+Shift+C");
    expect(html).toContain("Open shortcut settings");
    expect(html).toContain("Settings → Shortcuts");
    expect(html).toContain("Vim-style j/k/h/l/g/G");
    expect(html).toContain("Current page");
    expect(html.indexOf('id="shortcut-help-page:connection"')).toBeLessThan(html.indexOf('id="shortcut-help-global"'));
    expect(html).toContain("Profile test URL");
    expect(html).toContain("Search pages, sections or actions");
    expect(html).toContain("Element shortcuts (F2)");
    for (const screenId of SCREEN_IDS) {
      expect(html, screenId).toContain(
        screenById(screenId).title.replace(/&/g, "&amp;").replace(/</g, "&lt;"),
      );
    }
    expect(html).toContain("Linux desktop tab");
    expect(html).not.toContain("macOS widgets &amp; controls tab");
    expect(html).not.toContain("Native macOS VPN profile");
    for (const section of shortcutDirectorySections(undefined, "linux")) {
      for (const action of section.groups.flatMap((group) => group.actions)) {
        expect(html, action.id).toContain(
          action.label.replace(/&/g, "&amp;").replace(/</g, "&lt;"),
        );
      }
    }
  });
});
