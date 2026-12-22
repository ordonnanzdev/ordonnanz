import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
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
    onClick: () => setContainer((current) => current ? null : trigger.current?.closest<HTMLElement>(".i18n-root") ?? document.body),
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
      const direction = getComputedStyle(anchor).direction;
      const start = direction === "rtl" ? bounds.right - menu.offsetWidth : bounds.left;
      const below = bounds.bottom + gap;
      const top = below + menu.offsetHeight <= window.innerHeight - edge
        ? below : bounds.top - menu.offsetHeight - gap;
      menu.style.left = `${Math.max(edge, Math.min(start, window.innerWidth - menu.offsetWidth - edge))}px`;
      menu.style.top = `${Math.max(edge, Math.min(top, window.innerHeight - menu.offsetHeight - edge))}px`;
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
