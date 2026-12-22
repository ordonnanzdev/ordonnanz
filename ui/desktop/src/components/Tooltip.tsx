import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type RefObject } from "react";
import { createPortal } from "react-dom";

export const TOOLTIP_GRACE_MS = 1000;
export const TOOLTIP_FADE_MS = 160;
export const TOOLTIP_SHOW_DELAY_MS = 350;

const useIsomorphicLayoutEffect = typeof window !== "undefined" ? useLayoutEffect : useEffect;

interface TooltipPosition {
  left: number;
  top: number;
  placement: "top" | "bottom";
}

const clamp = (value: number, min: number, max: number): number =>
  Math.min(Math.max(value, min), Math.max(min, max));

export function useTooltip(triggerRef: RefObject<HTMLElement | null>, text: string, enabled = true) {
  const tooltipId = useId();
  const tooltipRef = useRef<HTMLDivElement>(null);
  const [position, setPosition] = useState<TooltipPosition | null>(null);
  const [open, setOpen] = useState(false);
  const [closing, setClosing] = useState(false);
  const triggerHoveredRef = useRef(false);
  const focusedRef = useRef(false);
  const tooltipHoveredRef = useRef(false);
  const showTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const closeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const fadeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearTimers = () => {
    if (showTimerRef.current !== null) {
      clearTimeout(showTimerRef.current);
      showTimerRef.current = null;
    }
    if (closeTimerRef.current !== null) {
      clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    if (fadeTimerRef.current !== null) {
      clearTimeout(fadeTimerRef.current);
      fadeTimerRef.current = null;
    }
  };

  const showTooltip = () => {
    clearTimers();
    setClosing(false);
    setOpen(true);
  };

  const scheduleShowTooltip = () => {
    if (open) {
      clearTimers();
      setClosing(false);
      return;
    }
    if (showTimerRef.current !== null) return;
    showTimerRef.current = setTimeout(() => {
      showTimerRef.current = null;
      if (!triggerHoveredRef.current && !focusedRef.current) return;
      setClosing(false);
      setOpen(true);
    }, TOOLTIP_SHOW_DELAY_MS);
  };

  const hideNow = () => {
    clearTimers();
    setOpen(false);
    setClosing(false);
  };

  const beginFade = () => {
    clearTimers();
    setClosing(true);
    fadeTimerRef.current = setTimeout(() => {
      fadeTimerRef.current = null;
      setOpen(false);
      setClosing(false);
    }, TOOLTIP_FADE_MS);
  };

  const scheduleFade = (delayMs: number) => {
    if (closeTimerRef.current !== null) clearTimeout(closeTimerRef.current);
    closeTimerRef.current = setTimeout(() => {
      closeTimerRef.current = null;
      if (focusedRef.current || triggerHoveredRef.current || tooltipHoveredRef.current) return;
      beginFade();
    }, Math.max(0, delayMs));
  };

  useEffect(() => () => clearTimers(), []);

  useEffect(() => {
    if (!enabled) {
      triggerHoveredRef.current = false;
      focusedRef.current = false;
      tooltipHoveredRef.current = false;
      clearTimers();
      setOpen(false);
      setClosing(false);
    }
    // Clearing timers is stable refs-only work; only enabled transitions matter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled]);

  useIsomorphicLayoutEffect(() => {
    if (!open) {
      setPosition(null);
      return;
    }
    const tooltip = tooltipRef.current;
    const trigger = triggerRef.current;
    if (!tooltip || !trigger) return;
    const place = () => {
      const viewportWidth = window.innerWidth;
      const viewportHeight = window.innerHeight;
      const margin = 8;
      const gap = 8;
      const anchor = trigger.getBoundingClientRect();
      const box = tooltip.getBoundingClientRect();
      let placement: "top" | "bottom" = "top";
      let top = anchor.top - box.height - gap;
      if (top < margin) {
        placement = "bottom";
        top = anchor.bottom + gap;
      }
      if (top + box.height > viewportHeight - margin) {
        top = Math.max(margin, viewportHeight - box.height - margin);
      }
      const centered = anchor.left + anchor.width / 2 - box.width / 2;
      const left = clamp(centered, margin, viewportWidth - box.width - margin);
      setPosition((previous) => {
        const next = { left: Math.round(left), top: Math.round(top), placement };
        if (
          previous &&
          previous.left === next.left &&
          previous.top === next.top &&
          previous.placement === next.placement
        ) {
          return previous;
        }
        return next;
      });
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open, text, triggerRef]);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        triggerHoveredRef.current = false;
        focusedRef.current = false;
        tooltipHoveredRef.current = false;
        hideNow();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
    // Closing helpers only touch refs/state setters.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const triggerProps = {
    "aria-describedby": open && position ? tooltipId : undefined,
    onMouseEnter: () => {
      if (!enabled) return;
      triggerHoveredRef.current = true;
      scheduleShowTooltip();
    },
    onMouseLeave: () => {
      triggerHoveredRef.current = false;
      if (showTimerRef.current !== null) {
        clearTimeout(showTimerRef.current);
        showTimerRef.current = null;
      }
      if (!open) return;
      if (focusedRef.current || tooltipHoveredRef.current) return;
      scheduleFade(TOOLTIP_GRACE_MS);
    },
    onFocus: () => {
      focusedRef.current = true;
      if (enabled) showTooltip();
    },
    onBlur: () => {
      focusedRef.current = false;
      if (!open) return;
      if (triggerHoveredRef.current || tooltipHoveredRef.current) return;
      scheduleFade(0);
    },
  };
  const tooltipStyle: CSSProperties = position
    ? { left: position.left, top: position.top }
    : { left: 0, top: 0, visibility: "hidden" };
  const tooltip = open &&
    typeof document !== "undefined" &&
    createPortal(
      <div
        ref={tooltipRef}
        id={tooltipId}
        role="tooltip"
        className={`custom-tooltip${closing ? " custom-tooltip--closing" : ""}`}
        data-placement={position?.placement ?? "top"}
        style={tooltipStyle}
        onMouseEnter={() => {
          tooltipHoveredRef.current = true;
          clearTimers();
          setClosing(false);
          setOpen(true);
        }}
        onMouseLeave={() => {
          tooltipHoveredRef.current = false;
          if (!open) return;
          if (focusedRef.current || triggerHoveredRef.current) return;
          beginFade();
        }}
      >
        {text}
      </div>,
      document.body,
    );
  return { triggerProps, tooltip };
}
