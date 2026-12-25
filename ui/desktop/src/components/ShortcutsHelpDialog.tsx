import { useMemo, useState } from "react";
import type { ScreenId } from "../navigation";
import { currentPlatform } from "../platform";
import {
  filterShortcutActions,
  formatShortcut,
  shortcutDirectorySections,
} from "../shortcuts";
import { ContextHelp, Button, Dialog, DialogActions } from "./ui";

export interface ShortcutsHelpDialogProps {
  open: boolean;
  bindings: Record<string, string>;
  currentScreen?: ScreenId;
  onClose: () => void;
  onOpenSettings: () => void;
}

export const ShortcutsHelpDialog = ({
  open,
  bindings,
  currentScreen,
  onClose,
  onOpenSettings,
}: ShortcutsHelpDialogProps) => {
  const [query, setQuery] = useState("");
  const close = () => {
    setQuery("");
    onClose();
  };
  const platform = currentPlatform();
  const sections = useMemo(() => {
    if (!open) return [];
    return shortcutDirectorySections(currentScreen, platform)
      .map((section) => ({
        ...section,
        groups: section.groups
          .map((group) => ({
            ...group,
            actions: filterShortcutActions(
              group.actions,
              query,
              bindings,
              platform,
              section.title,
            ),
          }))
          .filter((group) => group.actions.length > 0),
      }))
      .filter((section) => section.groups.length > 0);
  }, [open, currentScreen, query, bindings, platform]);
  const elementHintBinding = bindings["desktop.element-hints"] ?? "f2";
  return (
    <Dialog
      open={open}
      title="Keyboard shortcuts"
      guidance="Shortcuts for the current page appear first. Search by page, action or key. Settings → Shortcuts also includes terminal dashboard bindings, including Vim-style j/k/h/l/g/G when enabled."
      size="wide"
      onClose={close}
      footer={<DialogActions dismiss={<Button onClick={close}>Close</Button>} actions={
        <Button variant="primary" onClick={() => {
          setQuery("");
          onOpenSettings();
        }}>Open shortcut settings</Button>
      } />}
    >
      <div className="shortcut-help__search">
        <input
          className="ui-input shortcut-search"
          type="search"
          aria-label="Search shortcuts"
          placeholder="Search pages, sections or actions…"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <ContextHelp label="About element shortcuts">
          <span className="ui-field__hint" role="note">
            Element shortcuts ({formatShortcut(elementHintBinding, platform)}) temporarily label
            every visible control on the current page; press the shown key to use it.
          </span>
        </ContextHelp>
      </div>
      {sections.length === 0 ? (
        <p className="ui-field__hint" role="status">
          No shortcuts match “{query.trim()}”.
        </p>
      ) : (
        <div className="shortcut-help">
          {sections.map((section) => (
            <section
              key={section.id}
              className="shortcut-help__page"
              aria-labelledby={`shortcut-help-${section.id}`}
            >
              <h3 id={`shortcut-help-${section.id}`}>
                {section.title}
                {section.kind === "page" && section.screen === currentScreen && (
                  <span className="shortcut-help__current">Current page</span>
                )}
              </h3>
              {section.groups.map((group) => (
                <div key={group.group} className="shortcut-help__group">
                  <h4>{group.group}</h4>
                  <dl className="shortcut-help__list">
                    {group.actions.map((action) => {
                      const binding = bindings[action.id] ?? "";
                      return (
                        <div key={action.id} className="shortcut-help__row">
                          <dt>{action.label}</dt>
                          <dd>
                            {binding === "" ? (
                              <span className="shortcut-help__unset">Not set</span>
                            ) : (
                              <kbd className="shortcut-help__key" dir="ltr">
                                {formatShortcut(binding, platform)}
                              </kbd>
                            )}
                          </dd>
                        </div>
                      );
                    })}
                  </dl>
                </div>
              ))}
            </section>
          ))}
        </div>
      )}
    </Dialog>
  );
};
