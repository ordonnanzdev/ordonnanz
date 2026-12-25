import { useEffect, useId, useLayoutEffect, useRef, useState, type FocusEvent, type MouseEvent } from "react";
import { POPOVER_EXIT_MS, reducedMotionActive } from "./motion";

/** Decide whether moving keyboard focus to a help trigger should open its popover. */
export const helpFocusShouldOpen = (focusVisible: boolean, open: boolean): boolean =>
  focusVisible && !open;

/** Decide whether a click should toggle help; focus-opening consumes its paired click. */
export const helpClickShouldToggle = (openedByFocus: boolean): boolean =>
  !openedByFocus;

/** An open or exiting popup stays closed until its exit completes; it cannot reopen from a stale "closed" state. */
export const triggerShouldOpenPopover = (popupMounted: boolean): boolean => !popupMounted;

/** Return the next menu item index for vertical menu keyboard navigation. */
export const nextMenuIndex = (
  currentIndex: number,
  count: number,
  key: string,
): number | null => {
  if (count <= 0) return null;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  if (key !== "ArrowDown" && key !== "ArrowUp") return null;
  if (currentIndex < 0) return key === "ArrowUp" ? count - 1 : 0;
  const step = key === "ArrowDown" ? 1 : -1;
  return (currentIndex + step + count) % count;
};

/** A bottom sheet must never cover the trigger's hit target. Fall back to an
 * anchored, scrollable menu whenever the trigger is inside the sheet region. */
export const canUseMobileSheet = (
  viewportWidth: number,
  viewportHeight: number,
  anchorBottom: number,
  sheetHeight: number,
  edge = 8,
  gap = 6,
): boolean => viewportWidth <= 560 && anchorBottom + gap <= viewportHeight - edge - sheetHeight;

export function useAnchoredPopover(focusAction = false, openOnFocus = false, sheetOnMobile = false) {
  const id = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const popup = useRef<HTMLDivElement>(null);
  const focusOpened = useRef(false);
  const closeTimer = useRef<number | null>(null);
  const [container, setContainer] = useState<HTMLElement | null>(null);
  const [closing, setClosing] = useState(false);

  const clearCloseTimer = () => {
    if (closeTimer.current !== null) {
      window.clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
  };
  useEffect(() => () => {
    if (closeTimer.current !== null) window.clearTimeout(closeTimer.current);
  }, []);

  const openAt = (target: HTMLElement) => {
    clearCloseTimer();
    setClosing(false);
    setContainer(target);
  };
  const requestClose = () => {
    if (container === null || closing) return;
    if (reducedMotionActive()) {
      clearCloseTimer();
      setClosing(false);
      setContainer(null);
      return;
    }
    clearCloseTimer();
    setClosing(true);
    closeTimer.current = window.setTimeout(() => {
      closeTimer.current = null;
      setClosing(false);
      setContainer(null);
    }, POPOVER_EXIT_MS);
  };
  const isOpen = container !== null && !closing;
  const triggerProps = {
    ref: trigger,
    "aria-expanded": isOpen,
    "aria-controls": container ? id : undefined,
    onClick: (event: MouseEvent<HTMLButtonElement>) => {
      if (!helpClickShouldToggle(focusOpened.current)) {
        focusOpened.current = false;
        return;
      }
      const target = event.currentTarget.closest<HTMLElement>(".i18n-root") ?? document.body;
      if (!triggerShouldOpenPopover(container !== null)) {
        event.currentTarget.focus({ preventScroll: true });
        requestClose();
      } else {
        openAt(target);
      }
    },
    ...(openOnFocus ? {
      onFocus: (event: FocusEvent<HTMLButtonElement>) => {
        if (!helpFocusShouldOpen(event.currentTarget.matches(":focus-visible"), isOpen)) return;
        focusOpened.current = true;
        openAt(event.currentTarget.closest<HTMLElement>(".i18n-root") ?? document.body);
      },
    } : {}),
  };

  useLayoutEffect(() => {
    const anchor = trigger.current;
    const menu = popup.current;
    if (!container || closing || !anchor || !menu) return;

    const edge = 8;
    const gap = 6;
    const align = () => {
      const bounds = anchor.getBoundingClientRect();
      if (bounds.bottom <= 0 || bounds.top >= window.innerHeight ||
          bounds.right <= 0 || bounds.left >= window.innerWidth) {
        setContainer(null);
        return;
      }
      const sheetHeight = Math.max(0, Math.min(window.innerHeight - edge * 2, 520));
      const mobileSheet = sheetOnMobile && canUseMobileSheet(
        window.innerWidth, window.innerHeight, bounds.bottom, sheetHeight, edge, gap,
      );
      menu.dataset.mobileSheet = mobileSheet ? "true" : "false";
      if (mobileSheet) {
        menu.style.top = "auto";
        menu.style.right = `${edge}px`;
        menu.style.bottom = `${edge}px`;
        menu.style.left = `${edge}px`;
        menu.style.maxHeight = `${sheetHeight}px`;
        return;
      }
      menu.style.right = "auto";
      const belowTop = Math.max(edge, bounds.bottom + gap);
      const aboveBottom = Math.min(window.innerHeight - edge, bounds.top - gap);
      const spaceBelow = window.innerHeight - edge - belowTop;
      const spaceAbove = aboveBottom - edge;
      const fullHeight = menu.scrollHeight + menu.offsetHeight - menu.clientHeight;
      const opensBelow = fullHeight <= spaceBelow || spaceBelow >= spaceAbove;

      // Keep the trigger clickable and scroll the menu when neither side fits.
      menu.style.maxHeight = `${Math.max(0, opensBelow ? spaceBelow : spaceAbove)}px`;
      menu.style.top = opensBelow ? `${belowTop}px` : "auto";
      menu.style.bottom = opensBelow ? "auto" : `${window.innerHeight - aboveBottom}px`;
      const direction = getComputedStyle(anchor).direction;
      const width = menu.offsetWidth;
      const start = direction === "rtl" ? bounds.right - width : bounds.left;
      const end = direction === "rtl" ? bounds.left : bounds.right - width;
      const preferred = start + width > window.innerWidth - edge ? end : start;
      menu.style.left = `${Math.max(edge, Math.min(preferred, window.innerWidth - width - edge))}px`;
    };
    const closeOutside = (event: Event) => {
      if (event.target instanceof Node && !anchor.contains(event.target) && !menu.contains(event.target)) {
        requestClose();
      }
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.stopPropagation();
      event.preventDefault();
      anchor.focus();
      requestClose();
    };
    const scroll = (event: Event) => {
      if (!(event.target instanceof Node) || !menu.contains(event.target)) align();
    };

    align();
    if (focusAction) {
      menu.querySelector<HTMLElement>('[role="menuitem"]:not([disabled]):not([aria-disabled="true"]), button:not(:disabled), a[href]')
        ?.focus({ preventScroll: true });
    }
    document.addEventListener("pointerdown", closeOutside);
    document.addEventListener("focusin", closeOutside);
    document.addEventListener("keydown", escape, true);
    window.addEventListener("scroll", scroll, true);
    window.addEventListener("resize", align);
    return () => {
      document.removeEventListener("pointerdown", closeOutside);
      document.removeEventListener("focusin", closeOutside);
      document.removeEventListener("keydown", escape, true);
      window.removeEventListener("scroll", scroll, true);
      window.removeEventListener("resize", align);
    };
  }, [container, closing, focusAction, sheetOnMobile]);

  const closeFromAction = () => {
    trigger.current?.focus({ preventScroll: true });
    requestClose();
  };
  return { id, popup, container, closing, open: isOpen, triggerProps, closeFromAction };
}
