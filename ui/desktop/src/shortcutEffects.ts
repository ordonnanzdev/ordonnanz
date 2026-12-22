import type { ShortcutActionDefinition } from "./shortcutTypes";

export const SHORTCUT_TARGET_ATTRIBUTE = "data-shortcut";
export const OPEN_DIALOG_SELECTOR =
  '[role="dialog"][aria-modal="true"], [role="alertdialog"]';

export interface ShortcutElementLike {
  disabled?: boolean;
  getAttribute?: (name: string) => string | null;
  hasAttribute?: (name: string) => boolean;
  setAttribute?: (name: string, value: string) => void;
  removeAttribute?: (name: string) => void;
  click?: () => void;
  focus?: (options?: { preventScroll?: boolean }) => void;
  scrollIntoView?: (options?: { block?: string; inline?: string; behavior?: string }) => void;
  classList?: { add?: (...tokens: string[]) => void; remove?: (...tokens: string[]) => void };
  contains?: (other: unknown) => boolean;
  getBoundingClientRect?: () => {
    left: number;
    top: number;
    right: number;
    bottom: number;
    width: number;
    height: number;
  };
}

export interface ShortcutDocumentLike {
  querySelector: (selector: string) => ShortcutElementLike | null;
  querySelectorAll?: (selector: string) => ArrayLike<ShortcutElementLike>;
  getElementById?: (id: string) => ShortcutElementLike | null;
  body?: unknown;
  addEventListener?: (type: string, listener: (event: unknown) => void, capture?: boolean) => void;
  removeEventListener?: (type: string, listener: (event: unknown) => void, capture?: boolean) => void;
  createElement?: (tag: string) => ShortcutElementLike & Record<string, unknown>;
}

const defaultDocument = (): ShortcutDocumentLike | null =>
  typeof document === "undefined" ? null : (document as unknown as ShortcutDocumentLike);

export const shortcutTargetSelector = (target: string): string =>
  `[${SHORTCUT_TARGET_ATTRIBUTE}="${target.replace(/["\\]/g, "\\$&")}"]`;

export const findShortcutTarget = (
  target: string,
  doc: ShortcutDocumentLike | null = defaultDocument(),
): ShortcutElementLike | null => {
  if (!doc || typeof doc.querySelector !== "function") return null;
  try {
    return doc.querySelector(shortcutTargetSelector(target));
  } catch {
    return null;
  }
};

export const findOpenShortcutDialog = (
  doc: ShortcutDocumentLike | null = defaultDocument(),
): ShortcutElementLike | null => {
  if (!doc || typeof doc.querySelector !== "function") return null;
  try {
    return doc.querySelector(OPEN_DIALOG_SELECTOR);
  } catch {
    return null;
  }
};

/**
 * Execute a page shortcut against its target element. When a modal dialog is open, only
 * targets inside that dialog are allowed so page shortcuts never mutate the background.
 */
export const executeShortcutEffect = (
  action: Pick<ShortcutActionDefinition, "target" | "effect">,
  doc: ShortcutDocumentLike | null = defaultDocument(),
): boolean => {
  if (!action.target) return false;
  const element = findShortcutTarget(action.target, doc);
  if (!element) return false;
  if (element.disabled) return false;
  if (element.getAttribute?.("aria-disabled") === "true") return false;
  const dialog = findOpenShortcutDialog(doc);
  if (dialog && dialog !== element && !dialog.contains?.(element)) return false;
  const effect = action.effect ?? "click";
  if (effect === "focus") {
    element.focus?.({ preventScroll: true });
    element.scrollIntoView?.({ block: "nearest" });
    return typeof element.focus === "function" || typeof element.scrollIntoView === "function";
  }
  if (effect === "section") {
    element.scrollIntoView?.({ block: "start" });
    if (!element.hasAttribute?.("tabindex")) {
      element.setAttribute?.("tabindex", "-1");
    }
    element.focus?.({ preventScroll: true });
    element.classList?.add?.("shortcut-target-flash");
    return (
      typeof element.scrollIntoView === "function" ||
      typeof element.focus === "function" ||
      typeof element.setAttribute === "function"
    );
  }
  element.click?.();
  return typeof element.click === "function";
};

const ELEMENT_HINT_KEY_POOL =
  "asdfghjklqwertyuiopzxcvbnmASDFGHJKLQWERTYUIOPZXCVBNM1234567890";

/** Deterministic single-key labels for element-hint mode, one per focusable control. */
export const elementHintKeys = (count: number): string[] =>
  Array.from(ELEMENT_HINT_KEY_POOL.slice(0, Math.max(0, count)));

export const assignElementHintKeys = (
  labels: string[],
): Array<{ key: string; label: string }> =>
  elementHintKeys(labels.length).map((key, index) => ({
    key,
    label: labels[index] ?? `Element ${index + 1}`,
  }));

const cleanLabel = (value: string | null | undefined): string =>
  (value ?? "").replace(/\s+/g, " ").trim();

export const describeElementHintTarget = (element: {
  tagName?: string;
  getAttribute?: (name: string) => string | null;
  textContent?: string | null;
}): string => {
  const label =
    cleanLabel(element.getAttribute?.("aria-label"))
    || cleanLabel(element.getAttribute?.("title"))
    || cleanLabel(element.textContent)
    || cleanLabel(element.getAttribute?.("placeholder"))
    || cleanLabel(element.getAttribute?.("name"))
    || (element.tagName ?? "element").toLowerCase();
  return label.slice(0, 80);
};

const ELEMENT_HINT_SELECTOR = [
  "button:not([disabled])",
  '[role="tab"]:not([disabled])',
  '[role="switch"]:not([disabled])',
  "a[href]",
  'input:not([disabled]):not([type="hidden"])',
  "select:not([disabled])",
  "textarea:not([disabled])",
  '[tabindex]:not([tabindex="-1"])',
].join(", ");

interface HintElement extends ShortcutElementLike {
  tagName?: string;
  className?: string;
  textContent?: string | null;
  closest?: (selector: string) => unknown;
  style?: Record<string, string>;
  remove?: () => void;
  appendChild?: (child: unknown) => unknown;
}

interface HintDocument {
  querySelector: (selector: string) => ShortcutElementLike | null;
  querySelectorAll: (selector: string) => ArrayLike<ShortcutElementLike>;
  getElementById?: (id: string) => ShortcutElementLike | null;
  body: HintElement & { appendChild: (child: unknown) => unknown };
  createElement: (tag: string) => HintElement;
  addEventListener: (type: string, listener: (event: unknown) => void, capture?: boolean) => void;
  removeEventListener: (type: string, listener: (event: unknown) => void, capture?: boolean) => void;
}

/**
 * Label every visible interactive control on the current page with a temporary single-key
 * shortcut. Pressing a labeled key activates or focuses that control; Escape, a click, scroll
 * or resize cancels the mode. Returns a cleanup function.
 */
export const openElementHints = (doc: HintDocument | null = null): (() => void) => {
  const targetDocument =
    doc ?? (typeof document === "undefined" ? null : (document as unknown as HintDocument));
  if (!targetDocument || typeof targetDocument.querySelectorAll !== "function") {
    return () => undefined;
  }
  const root =
    targetDocument.querySelector("#main-content")
    ?? targetDocument.body
    ?? null;
  if (!root) return () => undefined;
  const all = Array.from(
    targetDocument.querySelectorAll(ELEMENT_HINT_SELECTOR),
  ) as HintElement[];
  const targets = all.filter((element) => {
    if (element.closest?.("[data-shortcut-hints-ignore], [data-shortcut-hints-overlay]")) {
      return false;
    }
    const rect = element.getBoundingClientRect?.();
    return !rect || rect.width > 0 || rect.height > 0;
  });
  if (targets.length === 0) return () => undefined;
  const keys = elementHintKeys(targets.length);
  const cleanupCallbacks: Array<() => void> = [];
  let active = true;
  const cleanup = () => {
    if (!active) return;
    active = false;
    while (cleanupCallbacks.length > 0) {
      cleanupCallbacks.pop()?.();
    }
    overlay.remove?.();
    for (const element of targets) {
      element.removeAttribute?.("data-element-hint");
    }
  };
  const overlay = targetDocument.createElement("div");
  overlay.className = "element-hints-overlay";
  overlay.setAttribute?.("data-shortcut-hints-overlay", "");
  overlay.setAttribute?.("aria-label", "Element shortcuts");
  const status = targetDocument.createElement("div");
  status.className = "element-hints-status";
  status.setAttribute?.("role", "status");
  status.textContent = `Element shortcuts active for ${targets.length} controls. Press a shown key to use a control, or Escape to cancel.`;
  overlay.appendChild?.(status);
  const entries = targets.map((element, index) => {
    const key = keys[index] ?? "";
    const label = describeElementHintTarget(element);
    const badge = targetDocument.createElement("span");
    badge.className = "element-hint-badge";
    badge.setAttribute?.("aria-hidden", "true");
    badge.textContent = key;
    const rect = element.getBoundingClientRect?.();
    if (rect && badge.style) {
      badge.style.left = `${Math.max(4, rect.left + rect.width / 2)}px`;
      badge.style.top = `${Math.max(4, rect.top)}px`;
    }
    overlay.appendChild?.(badge);
    element.setAttribute?.("data-element-hint", key);
    element.setAttribute?.("aria-keyshortcuts", key);
    return { key, label, element };
  });
  targetDocument.body.appendChild(overlay);
  const onKeyDown = (event: unknown) => {
    const keyboardEvent = event as {
      key?: string;
      isComposing?: boolean;
      ctrlKey?: boolean;
      altKey?: boolean;
      metaKey?: boolean;
      preventDefault?: () => void;
      stopPropagation?: () => void;
    };
    keyboardEvent.preventDefault?.();
    keyboardEvent.stopPropagation?.();
    if (
      keyboardEvent.key === "Escape"
      || keyboardEvent.isComposing
      || keyboardEvent.ctrlKey
      || keyboardEvent.altKey
      || keyboardEvent.metaKey
    ) {
      cleanup();
      return;
    }
    const entry = entries.find((candidate) => candidate.key === keyboardEvent.key);
    if (!entry) return;
    const { element } = entry;
    cleanup();
    const tag = (element.tagName ?? "").toUpperCase();
    const isField = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if (isField) {
      element.scrollIntoView?.({ block: "nearest" });
      element.focus?.({ preventScroll: false });
    } else {
      element.scrollIntoView?.({ block: "nearest" });
      element.click?.();
    }
  };
  const onPointer = () => cleanup();
  const cancel = () => cleanup();
  targetDocument.addEventListener("keydown", onKeyDown, true);
  cleanupCallbacks.push(() =>
    targetDocument.removeEventListener("keydown", onKeyDown, true),
  );
  targetDocument.addEventListener("click", onPointer, true);
  cleanupCallbacks.push(() =>
    targetDocument.removeEventListener("click", onPointer, true),
  );
  if (typeof window !== "undefined") {
    window.addEventListener("resize", cancel);
    window.addEventListener("scroll", cancel, true);
    cleanupCallbacks.push(() => window.removeEventListener("resize", cancel));
    cleanupCallbacks.push(() => window.removeEventListener("scroll", cancel, true));
  }
  return cleanup;
};
