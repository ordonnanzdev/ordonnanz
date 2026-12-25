import { createContext, useContext, type ReactNode } from "react";
import type { ShortcutsSettings } from "./daemonApi";
import { SCREEN_IDS, screenById, type ScreenId } from "./navigation";
import { PAGE_SHORTCUT_ACTIONS } from "./pageShortcuts";
import { currentPlatform, type DesktopPlatform } from "./platform";
import type { ShortcutActionDefinition, ShortcutScope, ShortcutTab } from "./shortcutTypes";

export type {
  ShortcutActionDefinition,
  ShortcutEffect,
  ShortcutScope,
} from "./shortcutTypes";

const CORE_SHORTCUT_ACTIONS: readonly ShortcutActionDefinition[] = [
  {
    id: "desktop.help",
    scope: "desktop",
    group: "General",
    label: "Show keyboard shortcuts",
    description: "Open or close the shortcut help overlay without reaching for the mouse.",
  },
  {
    id: "desktop.element-hints",
    scope: "desktop",
    group: "General",
    label: "Element shortcuts",
    description: "Label every visible control on the current page with a temporary key; press a key to use that control.",
  },
  {
    id: "desktop.nav.connection",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Connection",
    description: "Open the Connection screen to connect, disconnect and inspect live status.",
  },
  {
    id: "desktop.nav.profiles",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Profiles",
    description: "Open the Profiles screen for profiles, subscriptions and import actions.",
  },
  {
    id: "desktop.nav.connections",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Connections",
    description: "Open live flows, recent connections and traffic samples.",
  },
  {
    id: "desktop.nav.routing",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Routing Core",
    description: "Open routing profiles, rules, bypass lists and validation.",
  },
  {
    id: "desktop.nav.routing-system",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Routing System",
    description: "Open the live map of OS interfaces, routes, DNS and proxy state.",
  },
  {
    id: "desktop.nav.route-tester",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Network Testing",
    description: "Open connection tests and route tracing.",
  },
  {
    id: "desktop.nav.core",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Core",
    description: "Open core install, CLI and daemon runtime settings.",
  },
  {
    id: "desktop.nav.logs",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Logs & events",
    description: "Open live logs and state-change events.",
  },
  {
    id: "desktop.nav.monitoring",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Monitoring",
    description: "Open storage, configuration and component resource usage.",
  },
  {
    id: "desktop.nav.gaming",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Optimizer",
    description: "Manage app and game priorities, routes and service timing.",
  },
  {
    id: "desktop.nav.settings",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Settings",
    description: "Open appearance, language, shortcuts, window and backup settings.",
  },
  {
    id: "desktop.nav.onboarding",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Permissions",
    description: "Open helper, TUN and system proxy readiness.",
  },
  {
    id: "desktop.nav.diagnostics",
    scope: "desktop",
    group: "Navigation",
    label: "Go to Diagnostics",
    description: "Open build, capability and support bundle information.",
  },
  {
    id: "desktop.connection.toggle",
    scope: "desktop",
    group: "Connection",
    label: "Connect or disconnect",
    description: "Ask the daemon to connect the current profile, or disconnect when already connected.",
  },
  {
    id: "tui.vim.down",
    scope: "terminal",
    group: "Vim-style keys",
    label: "Vim: move down",
    description: "Move the selection down in profiles or connections, or scroll logs down (j).",
  },
  {
    id: "tui.vim.up",
    scope: "terminal",
    group: "Vim-style keys",
    label: "Vim: move up",
    description: "Move the selection up in profiles or connections, or scroll logs up (k).",
  },
  {
    id: "tui.vim.prev-tab",
    scope: "terminal",
    group: "Vim-style keys",
    label: "Vim: previous tab",
    description: "Switch to the previous terminal dashboard tab (h).",
  },
  {
    id: "tui.vim.next-tab",
    scope: "terminal",
    group: "Vim-style keys",
    label: "Vim: next tab",
    description: "Switch to the next terminal dashboard tab (l).",
  },
  {
    id: "tui.vim.top",
    scope: "terminal",
    group: "Vim-style keys",
    label: "Vim: first tab",
    description: "Jump to Dashboard, the first terminal dashboard tab (g).",
  },
  {
    id: "tui.vim.bottom",
    scope: "terminal",
    group: "Vim-style keys",
    label: "Vim: last tab",
    description: "Jump to Logs, the last terminal dashboard tab (G, Shift+G).",
  },
  {
    id: "tui.details",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Show details",
    description: "Open details for the selected profile on Dashboard/Profiles or the selected connection on Connections.",
  },
  {
    id: "tui.quit",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Quit",
    description: "Close the terminal dashboard and return to the shell.",
  },
  {
    id: "tui.help",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Show shortcut help",
    description: "Open or close the shortcut list inside the terminal dashboard.",
  },
  {
    id: "tui.refresh",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Refresh",
    description: "Reload status, profiles, connections, logs and shortcuts from the daemon.",
  },
  {
    id: "tui.next-tab",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Next tab",
    description: "Move to the next dashboard tab.",
  },
  {
    id: "tui.prev-tab",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Previous tab",
    description: "Move to the previous dashboard tab.",
  },
  {
    id: "tui.tab-1",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Dashboard tab",
    description: "Jump to the status, profiles and DNS overview.",
  },
  {
    id: "tui.tab-2",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Profiles tab",
    description: "Jump to the profile list where Enter connects the selected profile.",
  },
  {
    id: "tui.tab-3",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Connections tab",
    description: "Jump to live and recent connections.",
  },
  {
    id: "tui.tab-4",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Logs tab",
    description: "Jump to daemon log entries.",
  },
  {
    id: "tui.up",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Move selection up",
    description: "Move the selection up in profiles or connections, or scroll logs.",
  },
  {
    id: "tui.down",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Move selection down",
    description: "Move the selection down in profiles or connections, or scroll logs.",
  },
  {
    id: "tui.activate",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Activate selected profile",
    description: "Connect the selected profile on the Profiles tab; on Dashboard it toggles the connection.",
  },
  {
    id: "tui.toggle-connection",
    scope: "terminal",
    group: "Terminal dashboard",
    label: "Connect or disconnect",
    description: "Toggle the connection from any terminal dashboard tab.",
  },
];

/** Full action catalog shared with the daemon defaults, page shortcuts and terminal dashboard. */
export const SHORTCUT_ACTIONS: readonly ShortcutActionDefinition[] = [
  ...CORE_SHORTCUT_ACTIONS,
  ...PAGE_SHORTCUT_ACTIONS,
];

const DESKTOP_DEFAULTS_MACOS: Record<string, string> = {
  "desktop.help": "f1",
  "desktop.element-hints": "f2",
  "desktop.nav.connection": "meta+1",
  "desktop.nav.profiles": "meta+2",
  "desktop.nav.gaming": "shift+meta+g",
  "desktop.nav.connections": "meta+3",
  "desktop.nav.routing": "meta+4",
  "desktop.nav.routing-system": "meta+5",
  "desktop.nav.route-tester": "meta+6",
  "desktop.nav.core": "meta+7",
  "desktop.nav.logs": "meta+8",
  "desktop.nav.monitoring": "shift+meta+m",
  "desktop.nav.settings": "meta+,",
  "desktop.nav.onboarding": "shift+meta+p",
  "desktop.nav.diagnostics": "shift+meta+d",
  "desktop.connection.toggle": "shift+meta+c",
};

const DESKTOP_DEFAULTS_WINDOWS_LINUX: Record<string, string> = {
  "desktop.help": "f1",
  "desktop.element-hints": "f2",
  "desktop.nav.connection": "ctrl+1",
  "desktop.nav.profiles": "ctrl+2",
  "desktop.nav.gaming": "ctrl+shift+g",
  "desktop.nav.connections": "ctrl+3",
  "desktop.nav.routing": "ctrl+4",
  "desktop.nav.routing-system": "ctrl+5",
  "desktop.nav.route-tester": "ctrl+6",
  "desktop.nav.core": "ctrl+7",
  "desktop.nav.logs": "ctrl+8",
  "desktop.nav.monitoring": "ctrl+shift+m",
  "desktop.nav.settings": "ctrl+,",
  "desktop.nav.onboarding": "ctrl+shift+p",
  "desktop.nav.diagnostics": "ctrl+shift+d",
  "desktop.connection.toggle": "ctrl+shift+c",
};

const TERMINAL_DEFAULTS: Record<string, string> = {
  "tui.details": "d",
  "tui.quit": "q",
  "tui.help": "?",
  "tui.refresh": "r",
  "tui.next-tab": "tab",
  "tui.prev-tab": "shift+tab",
  "tui.tab-1": "1",
  "tui.tab-2": "2",
  "tui.tab-3": "3",
  "tui.tab-4": "4",
  "tui.up": "up",
  "tui.down": "down",
  "tui.activate": "enter",
  "tui.toggle-connection": "space",
  "tui.vim.down": "j",
  "tui.vim.up": "k",
  "tui.vim.prev-tab": "h",
  "tui.vim.next-tab": "l",
  "tui.vim.top": "g",
  "tui.vim.bottom": "shift+g",
};

/** Platform-specific default bindings matching the daemon defaults on every OS. */
export const defaultShortcutBindings = (
  platform: DesktopPlatform = currentPlatform(),
): Record<string, string> => {
  const desktop = platform === "macos" ? DESKTOP_DEFAULTS_MACOS : DESKTOP_DEFAULTS_WINDOWS_LINUX;
  const bindings: Record<string, string> = {};
  for (const action of SHORTCUT_ACTIONS) {
    if (action.scope === "desktop") {
      bindings[action.id] = desktop[action.id] ?? "";
    } else if (action.scope === "page") {
      bindings[action.id] = action.defaultBinding ?? "";
    } else {
      bindings[action.id] = TERMINAL_DEFAULTS[action.id] ?? "";
    }
  }
  return bindings;
};

/** Default binding for one action on a platform, or "" when unbound. */
export const defaultShortcutBinding = (
  actionId: string,
  platform: DesktopPlatform = currentPlatform(),
): string => defaultShortcutBindings(platform)[actionId] ?? "";

/** Fresh settings with no overrides; defaults are resolved from the host platform. */
export const defaultShortcutSettings = (): ShortcutsSettings => ({
  enabled: true,
  show_hints: true,
  vim_keys: true,
  bindings: {},
});

const MODIFIER_ORDER = ["ctrl", "alt", "shift", "meta"] as const;
const NAMED_KEYS = new Set([
  "enter",
  "escape",
  "tab",
  "space",
  "backspace",
  "delete",
  "insert",
  "home",
  "end",
  "pageup",
  "pagedown",
  "up",
  "down",
  "left",
  "right",
  "f1",
  "f2",
  "f3",
  "f4",
  "f5",
  "f6",
  "f7",
  "f8",
  "f9",
  "f10",
  "f11",
  "f12",
]);
const PUNCTUATION_KEYS = new Set(["?", "/", ",", ".", ";", "'", "[", "]", "-", "=", "\\", "`"]);

const NAMED_KEY_EVENT_MAP: Record<string, string> = {
  escape: "escape",
  esc: "escape",
  enter: "enter",
  tab: "tab",
  backspace: "backspace",
  delete: "delete",
  insert: "insert",
  home: "home",
  end: "end",
  pageup: "pageup",
  pagedown: "pagedown",
  arrowup: "up",
  up: "up",
  arrowdown: "down",
  down: "down",
  arrowleft: "left",
  left: "left",
  arrowright: "right",
  right: "right",
  " ": "space",
  spacebar: "space",
  space: "space",
};

const MODIFIER_ONLY_KEYS = new Set([
  "control",
  "alt",
  "shift",
  "meta",
  "os",
  "altgraph",
  "dead",
  "unidentified",
  "capslock",
  "numlock",
  "scrolllock",
]);

const CODE_KEYS: Record<string, string> = {
  space: "space",
  enter: "enter",
  numpadenter: "enter",
  tab: "tab",
  escape: "escape",
  backspace: "backspace",
  delete: "delete",
  insert: "insert",
  home: "home",
  end: "end",
  pageup: "pageup",
  pagedown: "pagedown",
  arrowup: "up",
  arrowdown: "down",
  arrowleft: "left",
  arrowright: "right",
  minus: "-",
  equal: "=",
  bracketleft: "[",
  bracketright: "]",
  backslash: "\\",
  semicolon: ";",
  quote: "'",
  backquote: "`",
  slash: "/",
  comma: ",",
  period: ".",
};

const codeToKey = (code: string): string | null => {
  if (/^Key[A-Z]$/.test(code)) return code.slice(3).toLowerCase();
  if (/^Digit[0-9]$/.test(code)) return code.slice(5);
  if (/^F([1-9]|1[0-2])$/.test(code)) return code.toLowerCase();
  return CODE_KEYS[code.toLowerCase()] ?? null;
};

/** Whether one key token is part of the canonical shortcut grammar. */
export const isValidShortcutKey = (key: string): boolean => {
  if (NAMED_KEYS.has(key)) return true;
  if (key.length !== 1) return false;
  return /^[a-z0-9]$/.test(key) || PUNCTUATION_KEYS.has(key);
};

/**
 * Normalize a stored or typed binding to the canonical lowercase modifier order used by the
 * daemon. Returns "" for an intentionally unbound action and null for an invalid chord.
 */
export const normalizeShortcutBinding = (raw: string): string | null => {
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === "") return "";
  if (trimmed.length > 64) return null;
  const parts = trimmed.split("+").map((part) => part.trim());
  const key = parts[parts.length - 1] ?? "";
  if (!isValidShortcutKey(key)) return null;
  const seen = new Set<string>();
  for (const modifier of parts.slice(0, -1)) {
    if (!(MODIFIER_ORDER as readonly string[]).includes(modifier) || seen.has(modifier)) {
      return null;
    }
    seen.add(modifier);
  }
  const ordered = MODIFIER_ORDER.filter((modifier) => seen.has(modifier));
  return ordered.length === 0 ? key : `${ordered.join("+")}+${key}`;
};

export interface ShortcutKeyEventLike {
  key: string;
  code?: string;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  metaKey: boolean;
  isComposing?: boolean;
}

/**
 * Convert a keyboard event to the canonical chord grammar. Physical key codes are used when a
 * control modifier is held so macOS Option+digit and non-Latin layouts still resolve to the same
 * chord the terminal receives.
 */
export const shortcutChordFromEvent = (event: ShortcutKeyEventLike): string | null => {
  if (event.isComposing) return null;
  const lowered = event.key.toLowerCase();
  if (MODIFIER_ONLY_KEYS.has(lowered)) return null;
  let key: string | null = null;
  let shift = event.shiftKey;
  const hasCommandModifier = event.ctrlKey || event.altKey || event.metaKey;
  if (hasCommandModifier && typeof event.code === "string" && event.code !== "") {
    key = codeToKey(event.code);
  }
  if (key === null) {
    if (event.key === " ") {
      key = "space";
      shift = false;
    } else if (NAMED_KEY_EVENT_MAP[lowered]) {
      key = NAMED_KEY_EVENT_MAP[lowered];
      if (key === "space") shift = false;
    } else if (event.key.length === 1) {
      if (/^[a-z0-9]$/.test(lowered)) {
        key = lowered;
      } else if (PUNCTUATION_KEYS.has(lowered)) {
        key = lowered;
        shift = false;
      } else {
        return null;
      }
    } else if (/^f([1-9]|1[0-2])$/.test(lowered)) {
      key = lowered;
    } else {
      return null;
    }
  }
  const modifiers: string[] = [];
  if (event.ctrlKey) modifiers.push("ctrl");
  if (event.altKey) modifiers.push("alt");
  if (shift) modifiers.push("shift");
  if (event.metaKey) modifiers.push("meta");
  return modifiers.length === 0 ? key : `${modifiers.join("+")}+${key}`;
};

/** Whether key events on this target belong to typing or shortcut capture, not global actions. */
export const isShortcutEditableTarget = (target: unknown): boolean => {
  if (!target || typeof target !== "object") return false;
  const element = target as {
    closest?: (selector: string) => unknown;
    tagName?: string;
    isContentEditable?: boolean;
  };
  if (element.isContentEditable) return true;
  if (typeof element.closest === "function") {
    try {
      const editable = element.closest(
        'input, textarea, select, [contenteditable=""], [contenteditable="true"], [role="textbox"], [role="combobox"], [data-shortcut-capture]',
      ) as { matches?: (selector: string) => boolean } | null;
      if (editable) {
        // The narrow section picker is navigation, not text entry: keep page
        // shortcuts available after a shortcut moves focus to that selector.
        if (typeof editable.matches === "function" && editable.matches("select[data-ui-tab-picker]")) {
          return false;
        }
        return true;
      }
    } catch {
      // Non-DOM targets (for example minimal test doubles) do not support selectors.
    }
  }
  const tag = typeof element.tagName === "string" ? element.tagName.toUpperCase() : "";
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
};

/** Merge daemon overrides onto platform defaults; omitted or invalid entries use defaults. */
export const resolveShortcutBindings = (
  settings?: Partial<Pick<ShortcutsSettings, "bindings">> | null,
  platform: DesktopPlatform = currentPlatform(),
): Record<string, string> => {
  const resolved = defaultShortcutBindings(platform);
  for (const action of SHORTCUT_ACTIONS) {
    const override = settings?.bindings?.[action.id];
    if (typeof override !== "string") continue;
    if (override === "") {
      resolved[action.id] = "";
      continue;
    }
    const normalized = normalizeShortcutBinding(override);
    if (normalized) resolved[action.id] = normalized;
  }
  return resolved;
};

/** Whether an action's target UI exists on the given host platform. */
export const shortcutActionAvailable = (
  action: ShortcutActionDefinition,
  platform: DesktopPlatform = currentPlatform(),
): boolean => !action.platforms || action.platforms.includes(platform);

/** Find the action bound to a chord for one surface/page, or null when unbound. */
export const findShortcutAction = (
  bindings: Record<string, string>,
  chord: string,
  scope: ShortcutScope,
  screen?: ScreenId,
  platform: DesktopPlatform = currentPlatform(),
  tab: ShortcutTab = screen === "routing" ? "rules" : "connection",
): ShortcutActionDefinition | null =>
  SHORTCUT_ACTIONS.find(
    (action) =>
      action.scope === scope &&
      (scope !== "page" || action.screen === screen) &&
      (!action.tab || action.tab === tab) &&
      shortcutActionAvailable(action, platform) &&
      bindings[action.id] !== "" &&
      normalizeShortcutBinding(bindings[action.id] ?? "") === chord,
  ) ?? null;

export interface ShortcutConflict {
  binding: string;
  actions: ShortcutActionDefinition[];
}

const conflictContexts = (
  platform: DesktopPlatform = currentPlatform(),
): ShortcutActionDefinition[][] => {
  const available = SHORTCUT_ACTIONS.filter((action) =>
    shortcutActionAvailable(action, platform),
  );
  const desktop = available.filter((action) => action.scope === "desktop");
  const terminal = available.filter((action) => action.scope === "terminal");
  const pages = SCREEN_IDS.map((screen) => ({
    screen,
    actions: available.filter(
      (action) => action.scope === "page" && action.screen === screen,
    ),
  })).filter((entry) => entry.actions.length > 0);
  const contexts: ShortcutActionDefinition[][] = [];
  for (const page of pages) {
    const tabs = new Set(page.actions.flatMap((action) => action.tab ? [action.tab] : []));
    if (tabs.size > 0) {
      for (const tab of tabs) {
        contexts.push([...desktop, ...page.actions.filter((action) => !action.tab || action.tab === tab)]);
      }
    } else {
      contexts.push([...desktop, ...page.actions]);
    }
  }
  if (pages.length === 0) contexts.push(desktop);
  contexts.push(terminal);
  return contexts;
};

/**
 * Actions that currently share the same non-empty chord within one runtime context.
 * Page shortcuts may reuse a key on different pages; they may not collide with global
 * desktop shortcuts, with another action on the same page, or with actions whose UI is
 * absent on the host platform.
 */
export const findShortcutConflicts = (
  bindings: Record<string, string>,
  platform: DesktopPlatform = currentPlatform(),
): ShortcutConflict[] => {
  const conflicts: ShortcutConflict[] = [];
  const seen = new Set<string>();
  for (const context of conflictContexts(platform)) {
    const byBinding = new Map<string, ShortcutActionDefinition[]>();
    for (const action of context) {
      const raw = bindings[action.id];
      if (!raw) continue;
      const normalized = normalizeShortcutBinding(raw);
      if (!normalized) continue;
      const list = byBinding.get(normalized) ?? [];
      list.push(action);
      byBinding.set(normalized, list);
    }
    for (const [binding, actions] of byBinding.entries()) {
      if (actions.length <= 1) continue;
      const ids = actions.map((action) => action.id).sort();
      const signature = `${binding}:${ids.join(",")}`;
      if (seen.has(signature)) continue;
      seen.add(signature);
      conflicts.push({ binding, actions });
    }
  }
  return conflicts;
};

const NAMED_KEY_DISPLAY: Record<string, string> = {
  enter: "Enter",
  escape: "Esc",
  tab: "Tab",
  space: "Space",
  backspace: "Backspace",
  delete: "Delete",
  insert: "Insert",
  home: "Home",
  end: "End",
  pageup: "PgUp",
  pagedown: "PgDn",
  up: "Up",
  down: "Down",
  left: "Left",
  right: "Right",
};

const MODIFIER_DISPLAY: Record<string, string> = {
  ctrl: "Ctrl",
  alt: "Alt",
  shift: "Shift",
  meta: "Meta",
};

const MAC_MODIFIER_DISPLAY: Record<string, string> = {
  ctrl: "⌃",
  alt: "⌥",
  shift: "⇧",
  meta: "⌘",
};

/** Human-readable key label for the platform, "Not set" for an unbound action. */
export const formatShortcut = (
  binding: string,
  platform: DesktopPlatform = currentPlatform(),
): string => {
  const normalized = normalizeShortcutBinding(binding);
  if (normalized === "") return "Not set";
  if (normalized === null) return binding.trim() === "" ? "Not set" : binding;
  const parts = normalized.split("+");
  const key = parts[parts.length - 1] ?? "";
  const modifiers = parts.slice(0, -1);
  const keyLabel =
    NAMED_KEY_DISPLAY[key]
    ?? (/^f([1-9]|1[0-2])$/.test(key)
      ? key.toUpperCase()
      : /^[a-z]$/.test(key)
        ? key.toUpperCase()
        : key);
  if (platform === "macos") {
    return `${modifiers.map((modifier) => MAC_MODIFIER_DISPLAY[modifier] ?? modifier).join("")}${keyLabel}`;
  }
  return [...modifiers.map((modifier) => MODIFIER_DISPLAY[modifier] ?? modifier), keyLabel].join("+");
};

const ARIA_MODIFIER_DISPLAY: Record<string, string> = {
  ctrl: "Control",
  alt: "Alt",
  shift: "Shift",
  meta: "Meta",
};

const ARIA_KEY_DISPLAY: Record<string, string> = {
  enter: "Enter",
  escape: "Escape",
  tab: "Tab",
  space: "Space",
  backspace: "Backspace",
  delete: "Delete",
  insert: "Insert",
  home: "Home",
  end: "End",
  pageup: "PageUp",
  pagedown: "PageDown",
  up: "ArrowUp",
  down: "ArrowDown",
  left: "ArrowLeft",
  right: "ArrowRight",
};

/** WAI-ARIA `aria-keyshortcuts` value for one canonical chord. */
export const formatAriaKeyshortcuts = (binding: string): string => {
  const normalized = normalizeShortcutBinding(binding);
  if (!normalized) return "";
  const parts = normalized.split("+");
  const key = parts[parts.length - 1] ?? "";
  const modifiers = parts
    .slice(0, -1)
    .map((modifier) => ARIA_MODIFIER_DISPLAY[modifier] ?? modifier);
  const keyLabel =
    ARIA_KEY_DISPLAY[key]
    ?? (/^f([1-9]|1[0-2])$/.test(key)
      ? key.toUpperCase()
      : /^[a-z]$/.test(key)
        ? key.toUpperCase()
        : key);
  return [...modifiers, keyLabel].join("+");
};

export interface ShortcutActionGroup {
  group: string;
  actions: ShortcutActionDefinition[];
}

const groupActions = (actions: readonly ShortcutActionDefinition[]): ShortcutActionGroup[] => {
  const groups: ShortcutActionGroup[] = [];
  for (const action of actions) {
    let entry = groups.find((candidate) => candidate.group === action.group);
    if (!entry) {
      entry = { group: action.group, actions: [] };
      groups.push(entry);
    }
    entry.actions.push(action);
  }
  return groups;
};

/** Catalog entries for one surface grouped in catalog order. */
export const groupedShortcutActions = (
  scope: ShortcutScope,
  screen?: ScreenId,
  platform: DesktopPlatform = currentPlatform(),
): ShortcutActionGroup[] =>
  groupActions(
    SHORTCUT_ACTIONS.filter(
      (action) =>
        action.scope === scope &&
        (scope !== "page" || action.screen === screen) &&
        shortcutActionAvailable(action, platform),
    ),
  );

/** All page-scoped shortcuts available on the platform, optionally only for one screen. */
export const pageShortcutActions = (
  screen?: ScreenId,
  platform: DesktopPlatform = currentPlatform(),
): ShortcutActionDefinition[] =>
  SHORTCUT_ACTIONS.filter(
    (action) =>
      action.scope === "page" &&
      (screen === undefined || action.screen === screen) &&
      shortcutActionAvailable(action, platform),
  );

export interface ShortcutDirectorySection {
  id: string;
  title: string;
  kind: "global" | "page" | "terminal";
  screen?: ScreenId;
  groups: ShortcutActionGroup[];
}

/** Complete directory: current page first when supplied, then global, other pages and terminal. */
export const shortcutDirectorySections = (
  currentScreen?: ScreenId,
  platform: DesktopPlatform = currentPlatform(),
): ShortcutDirectorySection[] => {
  const sections: ShortcutDirectorySection[] = [];
  const pageSections = SCREEN_IDS.filter((screen) =>
    SHORTCUT_ACTIONS.some(
      (action) =>
        action.scope === "page" &&
        action.screen === screen &&
        shortcutActionAvailable(action, platform),
    ),
  ).map((screen) => ({
    id: `page:${screen}`,
    title: screenById(screen).title,
    kind: "page" as const,
    screen,
    groups: groupedShortcutActions("page", screen, platform),
  }));
  const currentPage = currentScreen
    ? pageSections.find((section) => section.screen === currentScreen)
    : undefined;
  if (currentPage) sections.push(currentPage);
  sections.push({
    id: "global",
    title: "Desktop app",
    kind: "global",
    groups: groupedShortcutActions("desktop", undefined, platform),
  });
  for (const section of pageSections) {
    if (section.screen !== currentPage?.screen) sections.push(section);
  }
  sections.push({
    id: "terminal",
    title: "Terminal dashboard (ordonnanz tui)",
    kind: "terminal",
    groups: groupedShortcutActions("terminal", undefined, platform),
  });
  return sections;
};

/** Filter directory actions by page/section label, description, id or displayed key. */
export const filterShortcutActions = (
  actions: readonly ShortcutActionDefinition[],
  query: string,
  bindings: Record<string, string>,
  platform: DesktopPlatform = currentPlatform(),
  contextLabel = "",
): ShortcutActionDefinition[] => {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return [...actions];
  return actions.filter((action) => {
    const searchable = [
      action.label,
      action.description,
      action.id,
      action.group,
      action.screen ?? "",
      contextLabel,
      formatShortcut(bindings[action.id] ?? "", platform),
    ].join(" ").toLowerCase();
    return terms.every((term) => searchable.includes(term));
  });
};

/** Page action whose DOM target key matches, or null. */
export const shortcutActionForTarget = (target: string): ShortcutActionDefinition | null =>
  SHORTCUT_ACTIONS.find((action) => action.scope === "page" && action.target === target) ?? null;

const NAVIGATION_PREFIX = "desktop.nav.";

/** Screen id targeted by a desktop navigation action id, or null. */
export const desktopNavigationTarget = (actionId: string): ScreenId | null => {
  if (!actionId.startsWith(NAVIGATION_PREFIX)) return null;
  const candidate = actionId.slice(NAVIGATION_PREFIX.length);
  return (SCREEN_IDS as readonly string[]).includes(candidate) ? (candidate as ScreenId) : null;
};

export interface ShortcutsContextValue {
  settings: ShortcutsSettings;
  bindings: Record<string, string>;
  setShortcuts: (settings: ShortcutsSettings) => void;
  helpOpen: boolean;
  setHelpOpen: (open: boolean) => void;
}

export const ShortcutsContext = createContext<ShortcutsContextValue | null>(null);

export const ShortcutsProvider = ({
  value,
  children,
}: {
  value: ShortcutsContextValue;
  children: ReactNode;
}) => <ShortcutsContext.Provider value={value}>{children}</ShortcutsContext.Provider>;

const fallbackShortcuts = (): ShortcutsContextValue => ({
  settings: defaultShortcutSettings(),
  bindings: defaultShortcutBindings(),
  setShortcuts: () => undefined,
  helpOpen: false,
  setHelpOpen: () => undefined,
});

/** Access the current shortcut settings; returns platform defaults outside the provider. */
export const useShortcuts = (): ShortcutsContextValue =>
  useContext(ShortcutsContext) ?? fallbackShortcuts();
