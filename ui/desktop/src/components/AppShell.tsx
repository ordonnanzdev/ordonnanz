import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from "react";
import logo from "../assets/ordonnanz-logo-icon.png";
import type { ProfileView } from "../bridge/types";
import { COMPACT_NAV_GROUPS, NAV_GROUPS, screenById, type RoutingTab, type ScreenId } from "../navigation";
import { useDesktopLayout } from "../desktopLayout";
import { openDocumentation } from "../bridge/client";
import { notify } from "../notifications";
import { formatAriaKeyshortcuts, formatShortcut, useShortcuts } from "../shortcuts";
import { ActionPopover } from "./ActionPopover";
import { Icon } from "./Icon";
import { SidebarConnectionPanel, SidebarConnectionRail } from "./SidebarConnection";
import { SidebarProfiles } from "./SidebarProfiles";
import { Badge } from "./ui";

const cx = (...values: Array<string | false | null | undefined>): string =>
  values.filter(Boolean).join(" ");

const DESKTOP_SIDEBAR_QUERY = "(min-width: 1025px)";

const desktopSidebarNow = (): boolean => {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return true;
  return window.matchMedia(DESKTOP_SIDEBAR_QUERY).matches;
};

export interface AppShellProps {
  active: ScreenId;
  onNavigate: (screen: ScreenId, routingTab?: RoutingTab) => void;
  routingTab?: RoutingTab;
  children: ReactNode;
  actions?: ReactNode;
  statusSlot?: ReactNode;
  sidebarFooter?: ReactNode;
  initialDrawerOpen?: boolean;
  activeProfile?: string | null;
  onSelectProfile?: (profile: ProfileView) => void;
  onOpenProfilesImport?: () => void;
}

export const AppShell = ({
  active,
  onNavigate,
  routingTab = "rules",
  children,
  actions,
  statusSlot,
  sidebarFooter,
  initialDrawerOpen = false,
  activeProfile,
  onSelectProfile,
  onOpenProfilesImport,
}: AppShellProps) => {
  const [drawerOpen, setDrawerOpen] = useState(initialDrawerOpen);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({});
  const [desktopSidebar, setDesktopSidebar] = useState(desktopSidebarNow);
  const {
    layout,
    connectionDetailsOpen,
    setConnectionDetailsOpen,
    sidebarCollapsed,
    setSidebarCollapsed,
    sidebarConnectionPanel,
  } = useDesktopLayout();
  const drawer = useRef<HTMLElement>(null);
  const drawerTrigger = useRef<HTMLButtonElement>(null);
  const main = useRef<HTMLElement>(null);
  const { settings: shortcutSettings, bindings, setHelpOpen } = useShortcuts();
  const showShortcutHints = shortcutSettings.enabled && shortcutSettings.show_hints;
  const groups = layout === "compact" ? COMPACT_NAV_GROUPS : NAV_GROUPS;
  const collapsedRail = desktopSidebar && sidebarCollapsed;
  const connectionQuickAccess = sidebarConnectionPanel && active !== "connection";
  const isCurrent = (screen: { id: ScreenId; routingTab?: RoutingTab }) =>
    screen.id === active && (screen.routingTab === undefined || screen.routingTab === routingTab);
  const current = groups.flatMap((group) => group.screens).find(isCurrent) ?? screenById(active);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const media = window.matchMedia(DESKTOP_SIDEBAR_QUERY);
    const update = () => setDesktopSidebar(media.matches);
    update();
    media.addEventListener?.("change", update);
    return () => media.removeEventListener?.("change", update);
  }, []);

  useEffect(() => {
    if (desktopSidebar) setDrawerOpen(false);
  }, [desktopSidebar]);

  useEffect(() => {
    setOpenGroups({});
  }, [active, routingTab, layout]);

  useEffect(() => {
    if (!drawerOpen || typeof document === "undefined") return;
    drawer.current?.querySelector<HTMLButtonElement>('[aria-current="page"]')?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || document.querySelector("[data-ui-dialog]")) return;
      setDrawerOpen(false);
      drawerTrigger.current?.focus({ preventScroll: true });
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [drawerOpen]);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.title = `${current.title} · ordonnanz`;
    }
  }, [current.title]);

  const select = (screen: ScreenId, tab?: RoutingTab) => {
    onNavigate(screen, tab);
    if (drawerOpen) main.current?.focus({ preventScroll: true });
    setDrawerOpen(false);
  };

  const openConnectionQuickAccess = () => {
    select("connection");
    main.current?.focus({ preventScroll: true });
  };

  const handleDocsClick = (event: MouseEvent<HTMLAnchorElement>) => {
    if (typeof window === "undefined" || !window.isTauri) return;
    event.preventDefault();
    void openDocumentation().catch(() => notify("Could not open documentation in the default browser."));
  };

  const renderScreens = (screens: typeof NAV_GROUPS[number]["screens"], groupId: string) => (
    <ul className="app-shell__list" aria-labelledby={`nav-group-${groupId}`}>
      {screens.map((screen) => {
        const tab = screen.routingTab;
        const navShortcut = tab === "dns" ? "" : bindings[`desktop.nav.${screen.id}`] ?? "";
        const selected = screen === current;
        return (
          <li key={tab ?? screen.id}>
            <button
              type="button"
              className={cx("app-nav-item", selected && "app-nav-item--active")}
              aria-current={selected ? "page" : undefined}
              aria-keyshortcuts={
                shortcutSettings.enabled && navShortcut
                  ? formatAriaKeyshortcuts(navShortcut)
                  : undefined
              }
              onClick={() => select(screen.id, tab)}
            >
              <span className="app-nav-item__icon">
                <Icon name={screen.icon} size={18} />
              </span>
              <span>{screen.title}</span>
              {showShortcutHints && navShortcut && (
                <kbd className="app-nav-item__key" aria-hidden="true">
                  {formatShortcut(navShortcut)}
                </kbd>
              )}
            </button>
          </li>
        );
      })}
    </ul>
  );

  const renderRail = () => {
    const entries = groups.flatMap((group) => group.screens.map((screen) => ({ group, screen })));
    return (
      <nav className="app-shell__rail-nav" aria-label="Primary navigation">
        <ul className="app-shell__rail-list">
          {entries.map(({ group, screen }) => {
            const tab = screen.routingTab;
            const navShortcut = tab === "dns" ? "" : bindings[`desktop.nav.${screen.id}`] ?? "";
            const selected = screen === current;
            const shortcutHint = showShortcutHints && navShortcut ? formatShortcut(navShortcut) : "";
            const title = shortcutHint ? `${screen.title} · ${shortcutHint}` : screen.title;
            return (
              <li key={tab ? `${screen.id}-${tab}` : screen.id} data-group={group.id}>
                <button
                  type="button"
                  className={cx("app-rail-item", selected && "app-rail-item--active")}
                  aria-current={selected ? "page" : undefined}
                  aria-label={screen.title}
                  title={title}
                  aria-keyshortcuts={
                    shortcutSettings.enabled && navShortcut
                      ? formatAriaKeyshortcuts(navShortcut)
                      : undefined
                  }
                  onClick={() => select(screen.id, tab)}
                >
                  <Icon name={screen.icon} size={19} />
                </button>
              </li>
            );
          })}
        </ul>
        <SidebarConnectionRail
          present={connectionQuickAccess}
          onOpenConnection={openConnectionQuickAccess}
        />
      </nav>
    );
  };

  const renderGroup = (group: typeof NAV_GROUPS[number]) => {
    const groupActive = group.screens.some(isCurrent);
    const list = renderScreens(group.screens, group.id);
    if (layout === "compact" && group.id !== "essentials") {
      return (
        <details
          key={group.id}
          className="app-shell__group app-shell__group--collapsible"
          open={openGroups[group.id] ?? groupActive}
          onToggle={(event) => {
            const open = event.currentTarget.open;
            setOpenGroups((previous) => previous[group.id] === open ? previous : { ...previous, [group.id]: open });
          }}
        >
          <summary className="app-shell__group-summary">
            <span className="app-shell__group-label" id={`nav-group-${group.id}`}>
              {group.label}
            </span>
            <span className="app-shell__group-count" aria-hidden="true">{group.screens.length}</span>
            <Icon name="chevronRight" size={14} className="app-shell__group-chevron" />
          </summary>
          {list}
        </details>
      );
    }
    return (
      <div key={group.id} className="app-shell__group">
        <p className="app-shell__group-label" id={`nav-group-${group.id}`}>
          {group.label}
        </p>
        {list}
      </div>
    );
  };

  return (
    <div
      className={cx("app-shell", drawerOpen && "app-shell--drawer-open")}
      data-layout={layout}
      data-sidebar-collapsed={collapsedRail ? "true" : undefined}
    >
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <div
        className="app-shell__backdrop"
        role="presentation"
        aria-hidden="true"
        onClick={() => {
          setDrawerOpen(false);
          drawerTrigger.current?.focus({ preventScroll: true });
        }}
      />
      <aside ref={drawer} className="app-shell__sidebar" id="primary-sidebar" aria-label="Primary navigation"
        inert={!desktopSidebar && !drawerOpen ? true : undefined}>
        <div className={cx("app-shell__brand", collapsedRail && "app-shell__brand--rail")}>
          <img
            className="app-shell__brand-logo"
            src={logo}
            alt=""
            aria-hidden="true"
            width={44}
            height={44}
          />
          {!collapsedRail && (
            <div>
              <p className="app-shell__brand-name">
                ordonnanz{" "}<Badge>alpha</Badge>
              </p>
              <p className="app-shell__brand-tag">desktop client</p>
            </div>
          )}
        </div>
        {collapsedRail ? renderRail() : (
          <nav className="app-shell__nav">
            {groups.map(renderGroup)}
          </nav>
        )}
        {!collapsedRail && (
          <SidebarProfiles
            activeProfile={activeProfile}
            refreshKey={`${active}:${routingTab}`}
            onSelectProfile={onSelectProfile}
            onOpenProfilesImport={onOpenProfilesImport}
          />
        )}
        {!collapsedRail && (
          <SidebarConnectionPanel
            present={connectionQuickAccess}
            onOpenConnection={openConnectionQuickAccess}
          />
        )}
        {!collapsedRail && sidebarFooter && <div className="app-shell__footer">{sidebarFooter}</div>}
      </aside>
      <div className="app-shell__workspace">
        <header className="app-shell__header">
          <div className="app-shell__title-row">
            <button
              ref={drawerTrigger}
              type="button"
              className="app-shell__menu"
              aria-label={drawerOpen ? "Close navigation" : "Open navigation"}
              title={drawerOpen ? "Close navigation" : "Open navigation"}
              aria-expanded={drawerOpen}
              aria-controls="primary-sidebar"
              onClick={() => setDrawerOpen((open) => !open)}
            >
              <Icon name="menu" size={20} />
            </button>
            {desktopSidebar && (
              <button
                type="button"
                className="app-shell__sidebar-toggle"
                aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
                title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
                aria-controls="primary-sidebar"
                aria-expanded={!sidebarCollapsed}
                onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
              >
                <Icon name={sidebarCollapsed ? "panelLeftOpen" : "panelLeftClose"} size={18} />
              </button>
            )}
            <div className="app-shell__title-block">
              <div className="app-shell__title-main">
                <h1>{current.title}</h1>
                {statusSlot && <div className="app-shell__status">{statusSlot}</div>}
              </div>
              {layout === "detailed" && (
                <p className="app-shell__summary">{current.summary}</p>
              )}
            </div>
          </div>
          <div className="app-shell__header-side">
            <div className="app-shell__actions">
              {actions}
              {active === "connection" && (
                <button
                  type="button"
                  className="app-shell__shortcuts-button app-shell__details-button"
                  aria-expanded={connectionDetailsOpen}
                  aria-controls="connection-session-details"
                  onClick={() => setConnectionDetailsOpen(!connectionDetailsOpen)}
                >
                  <Icon name="info" size={17} />
                  <span>Details</span>
                </button>
              )}
            </div>
            <div className="app-shell__utilities">
              {layout === "compact" && (
                <a
                  className="app-shell__shortcuts-button app-shell__docs"
                  href="https://ordonnanzdev.github.io/docs"
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={handleDocsClick}
                >
                  <Icon name="bookOpen" size={16} />
                  <span>Documentation</span>
                </a>
              )}
              <button
                type="button"
                className="app-shell__shortcuts-button app-shell__shortcut-trigger"
                aria-label="Open keyboard shortcuts"
                aria-keyshortcuts={
                  shortcutSettings.enabled && bindings["desktop.help"]
                    ? formatAriaKeyshortcuts(bindings["desktop.help"])
                    : undefined
                }
                title="Open keyboard shortcuts"
                onClick={(event) => {
                  event.currentTarget.focus({ preventScroll: true });
                  setHelpOpen(true);
                }}
              >
                <Icon name="keyboard" size={17} />
                <span>Shortcuts</span>
                {bindings["desktop.help"] && (
                  <kbd aria-hidden="true">{formatShortcut(bindings["desktop.help"])}</kbd>
                )}
              </button>
            </div>
            <div className="app-shell__header-more">
              <ActionPopover label="More header actions" rowActions>
                {layout === "compact" && (
                  <a
                    className="ui-action-popover__link"
                    role="menuitem"
                    href="https://ordonnanzdev.github.io/docs"
                    target="_blank"
                    rel="noopener noreferrer"
                    onClick={handleDocsClick}
                  >
                    <Icon name="bookOpen" size={16} />
                    <span>Documentation</span>
                  </a>
                )}
                <button
                  type="button"
                  className="ui-action-popover__item"
                  role="menuitem"
                  onClick={() => setHelpOpen(true)}
                >
                  <Icon name="keyboard" size={16} />
                  <span>Keyboard shortcuts</span>
                </button>
              </ActionPopover>
            </div>
          </div>
        </header>
        <main ref={main} className="app-shell__main" id="main-content" tabIndex={-1}
          onFocus={() => setDrawerOpen(false)}>
          {children}
        </main>
      </div>
    </div>
  );
};
