import { useId, useLayoutEffect, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Button, IconButton } from "./ui";

export function ActionPopover({ label, shortcut, rowActions = false, children }: {
  label: string;
  shortcut?: string;
  rowActions?: boolean;
  children: ReactNode;
}) {
  const id = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const popup = useRef<HTMLDivElement>(null);
  const [container, setContainer] = useState<HTMLElement | null>(null);
  const triggerProps = {
    ref: trigger,
    shortcut,
    "aria-expanded": container !== null,
    "aria-controls": container ? id : undefined,
    onClick: (event: MouseEvent<HTMLButtonElement>) => {
      if (container) {
        event.currentTarget.focus({ preventScroll: true });
        setContainer(null);
      } else {
        setContainer(event.currentTarget.closest<HTMLElement>(".i18n-root") ?? document.body);
      }
    },
  };

  useLayoutEffect(() => {
    const anchor = trigger.current;
    const menu = popup.current;
    if (!container || !anchor || !menu) return;

    const edge = 8;
    const gap = 4;
    const align = () => {
      const bounds = anchor.getBoundingClientRect();
      if (bounds.bottom <= 0 || bounds.top >= window.innerHeight ||
          bounds.right <= 0 || bounds.left >= window.innerWidth) {
        setContainer(null);
        return;
      }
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
      const start = direction === "rtl" ? bounds.right - menu.offsetWidth : bounds.left;
      menu.style.left = `${Math.max(edge, Math.min(start, window.innerWidth - menu.offsetWidth - edge))}px`;
    };
    const closeOutside = (event: Event) => {
      if (event.target instanceof Node && !anchor.contains(event.target) && !menu.contains(event.target)) {
        setContainer(null);
      }
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.stopPropagation();
      event.preventDefault();
      anchor.focus();
      setContainer(null);
    };
    const scroll = (event: Event) => {
      if (!(event.target instanceof Node) || !menu.contains(event.target)) align();
    };

    align();
    menu.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus({ preventScroll: true });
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
  }, [container]);

  return <>
    {rowActions ? (
      <IconButton {...triggerProps} label={label} icon={<span aria-hidden="true">⋮</span>} />
    ) : (
      <Button {...triggerProps}>{label}</Button>
    )}
    {container && createPortal(
      <div id={id} ref={popup} role="group" aria-label={label} className="ui-action-popover"
        onClick={(event) => {
          if (!(event.target instanceof Element) || !event.target.closest("button:not(:disabled)")) return;
          trigger.current?.focus({ preventScroll: true });
          setContainer(null);
        }}>
        {children}
      </div>,
      container,
    )}
  </>;
}
