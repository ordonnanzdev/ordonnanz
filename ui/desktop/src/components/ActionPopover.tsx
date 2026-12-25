import {
  Children,
  cloneElement,
  isValidElement,
  type KeyboardEvent,
  type MouseEvent,
  type ReactElement,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { Icon } from "./Icon";
import { Button, IconButton } from "./ui";
import { nextMenuIndex, useAnchoredPopover } from "./useAnchoredPopover";

const menuItemSelector =
  '[role="menuitem"]:not([disabled]):not([aria-disabled="true"]), button:not(:disabled), a[href]';

const decorateMenuItems = (children: ReactNode): ReactNode =>
  Children.map(children, (child) => {
    if (!isValidElement(child)) return child;
    if (child.type === Button || child.type === "a") {
      const element = child as ReactElement<{ role?: string }>;
      return cloneElement(element, { role: element.props.role ?? "menuitem" });
    }
    return child;
  });

export function ActionPopover({ label, shortcut, rowActions = false, children }: {
  label: string;
  shortcut?: string;
  rowActions?: boolean;
  children: ReactNode;
}) {
  const { id, popup, container, closing, triggerProps, closeFromAction } = useAnchoredPopover(true, false, true);

  const moveFocus = (event: KeyboardEvent<HTMLDivElement>) => {
    const target = event.target;
    if (target instanceof Element && target.closest("input, select, textarea")) return;
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp"
      && event.key !== "Home" && event.key !== "End") return;
    const items = Array.from(popup.current?.querySelectorAll<HTMLElement>(menuItemSelector) ?? [])
      .filter((item) => item.getClientRects().length > 0);
    if (!items.length) return;
    const current = items.indexOf(document.activeElement as HTMLElement);
    const next = nextMenuIndex(current, items.length, event.key);
    if (next === null) return;
    event.preventDefault();
    items[next]?.focus();
  };

  const activateMenu = (event: MouseEvent<HTMLDivElement>) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;
    if (target.closest("[data-menu-keep-open], input, select, textarea, [role='switch'], [role='checkbox']")) {
      return;
    }
    if (target.closest("button:not(:disabled), a[href], [role='menuitem']:not([aria-disabled='true'])")) {
      closeFromAction();
    }
  };

  return <>
    {rowActions ? (
      <IconButton
        {...triggerProps}
        aria-haspopup="menu"
        shortcut={shortcut}
        label={label}
        className="ui-action-trigger"
        icon={<Icon name="actionsMenu" size={18} />}
      />
    ) : (
      <Button {...triggerProps} className="ui-action-trigger" aria-haspopup="menu" shortcut={shortcut}>{label}</Button>
    )}
    {container && createPortal(
      <div
        id={id}
        ref={popup}
        role="menu"
        aria-label={label}
        aria-hidden={closing ? true : undefined}
        inert={closing ? true : undefined}
        data-closing={closing ? "true" : undefined}
        className="ui-action-popover ui-action-popover--menu"
        onKeyDown={moveFocus}
        onClick={activateMenu}
      >
        {decorateMenuItems(children)}
      </div>,
      container,
    )}
  </>;
}
