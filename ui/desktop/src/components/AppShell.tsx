import { useEffect, useRef, useState, type ReactNode } from "react";
import logo from "../assets/ordonnanz-logo-icon.png";
import { NAV_GROUPS, screenById, type ScreenId } from "../navigation";
import { formatAriaKeyshortcuts, formatShortcut, useShortcuts } from "../shortcuts";
import { TruncatedText } from "./TruncatedText";
import { Badge } from "./ui";

const cx = (...values: Array<string | false | null | undefined>): string =>
  values.filter(Boolean).join(" ");

export interface AppShellProps {
  active: ScreenId;
  onNavigate: (screen: ScreenId) => void;
  children: ReactNode;
  actions?: ReactNode;
  statusSlot?: ReactNode;
  sidebarFooter?: ReactNode;
  initialDrawerOpen?: boolean;
}

export const AppShell = ({
  active,
  onNavigate,
  children,
  actions,
  statusSlot,
  sidebarFooter,
  initialDrawerOpen = false,
}: AppShellProps) => {
  const [drawerOpen, setDrawerOpen] = useState(initialDrawerOpen);
  const drawer = useRef<HTMLElement>(null);
  const drawerTrigger = useRef<HTMLButtonElement>(null);
  const main = useRef<HTMLElement>(null);
  const { settings: shortcutSettings, bindings, setHelpOpen } = useShortcuts();
  const showShortcutHints = shortcutSettings.enabled && shortcutSettings.show_hints;
  const current = screenById(active);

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

  const select = (screen: ScreenId) => {
    onNavigate(screen);
    if (drawerOpen) main.current?.focus({ preventScroll: true });
    setDrawerOpen(false);
  };

  return (
    <div className={cx("app-shell", drawerOpen && "app-shell--drawer-open")}>
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      {drawerOpen && (
        <div
          className="app-shell__backdrop"
          role="presentation"
          onClick={() => {
            setDrawerOpen(false);
            drawerTrigger.current?.focus({ preventScroll: true });
          }}
        />
      )}
      <aside ref={drawer} className="app-shell__sidebar" id="primary-sidebar" aria-label="Primary navigation">
        <div className="app-shell__brand">
          <img
            className="app-shell__brand-logo"
            src={logo}
            alt=""
            aria-hidden="true"
            width={44}
            height={44}
          />
          <div>
            <p className="app-shell__brand-name">
              ordonnanz{" "}<Badge>alpha</Badge>
            </p>
            <p className="app-shell__brand-tag">desktop client</p>
          </div>
        </div>
        <nav className="app-shell__nav">
          {NAV_GROUPS.map((group) => (
            <div key={group.id} className="app-shell__group">
              <p className="app-shell__group-label" id={`nav-group-${group.id}`}>
                {group.label}
              </p>
              <ul className="app-shell__list" aria-labelledby={`nav-group-${group.id}`}>
                {group.screens.map((screen) => {
                  const navShortcut = bindings[`desktop.nav.${screen.id}`] ?? "";
                  return (
                    <li key={screen.id}>
                      <button
                        type="button"
                        className={cx("app-nav-item", screen.id === active && "app-nav-item--active")}
                        aria-current={screen.id === active ? "page" : undefined}
                        aria-keyshortcuts={
                          shortcutSettings.enabled && navShortcut
                            ? formatAriaKeyshortcuts(navShortcut)
                            : undefined
                        }
                        onClick={() => select(screen.id)}
                      >
                        <span className="app-nav-item__glyph" aria-hidden="true">
                          {screen.glyph}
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
            </div>
          ))}
        </nav>
        {sidebarFooter && <div className="app-shell__footer">{sidebarFooter}</div>}
      </aside>
      <div className="app-shell__workspace">
        <header className="app-shell__header">
          <div className="app-shell__title-row">
            <button
              ref={drawerTrigger}
              type="button"
              className="app-shell__menu"
              aria-label="Open navigation"
              aria-expanded={drawerOpen}
              aria-controls="primary-sidebar"
              onClick={() => setDrawerOpen((open) => !open)}
            >
              <span aria-hidden="true">☰</span>
            </button>
            <div>
              <p className="eyebrow">Desktop client</p>
              <h1>{current.title}</h1>
              <p className="app-shell__summary">
                <TruncatedText text={current.summary} maxChars={110} />
              </p>
            </div>
          </div>
          <div className="app-shell__header-side">
            {statusSlot && <div className="app-shell__status">{statusSlot}</div>}
            {actions && <div className="app-shell__actions">{actions}</div>}
            <button
              type="button"
              className="app-shell__shortcuts-button"
              aria-label="Open keyboard shortcuts"
              aria-keyshortcuts={
                shortcutSettings.enabled && bindings["desktop.help"]
                  ? formatAriaKeyshortcuts(bindings["desktop.help"])
                  : undefined
              }
              title="Open keyboard shortcuts"
              onClick={() => setHelpOpen(true)}
            >
              <span aria-hidden="true">⌨</span>
              <span>Shortcuts</span>
              {bindings["desktop.help"] && (
                <kbd aria-hidden="true">{formatShortcut(bindings["desktop.help"])}</kbd>
              )}
            </button>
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
