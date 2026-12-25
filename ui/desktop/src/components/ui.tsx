import { Icon, type IconName } from "./Icon";
import { TruncatedText } from "./TruncatedText";
import { createPortal } from "react-dom";
import { useDesktopLayout } from "../desktopLayout";
import { useAnchoredPopover } from "./useAnchoredPopover";
import {
  createContext,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
  type Ref,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import { DIALOG_EXIT_MS, reducedMotionActive } from "./motion";

const cx = (...values: Array<string | false | null | undefined>): string =>
  values.filter(Boolean).join(" ");

export type Tone = "neutral" | "accent" | "success" | "warning" | "danger" | "info";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  ref?: Ref<HTMLButtonElement>;
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
  loading?: boolean;
  icon?: ReactNode;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const Button = ({
  variant = "secondary",
  size = "md",
  loading = false,
  icon,
  children,
  disabled,
  className,
  type = "button",
  shortcut,
  ...rest
}: ButtonProps) => (
  <button
    type={type}
    className={cx("ui-button", `ui-button--${variant}`, `ui-button--${size}`, className)}
    data-shortcut={shortcut}
    disabled={disabled || loading}
    aria-busy={loading || undefined}
    {...rest}
  >
    {loading ? <Spinner label="Working" inline /> : icon}
    {children != null && <span>{children}</span>}
  </button>
);

export interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  ref?: Ref<HTMLButtonElement>;
  label: string;
  icon: ReactNode;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const IconButton = ({ label, icon, className, type = "button", shortcut, ...rest }: IconButtonProps) => (
  <button
    type={type}
    className={cx("ui-icon-button", className)}
    aria-label={label}
    title={label}
    data-shortcut={shortcut}
    {...rest}
  >
    {icon}
  </button>
);

/** Present contextual help in a popover in either desktop layout. */
export const ContextHelpPopover = ({ label, children }: { label: string; children: ReactNode }) => {
  const { layout } = useDesktopLayout();
  const { id, popup, container, closing, open, triggerProps } = useAnchoredPopover(false, true);
  const content = (
    <div id={id} ref={popup} className={cx("ui-action-popover", "ui-help-popover", layout === "detailed" && "ui-help-popover--detailed")} role="note"
      aria-labelledby={`${id}-heading`} hidden={!container}
      aria-hidden={closing ? true : undefined}
      inert={closing ? true : undefined}
      data-closing={closing ? "true" : undefined}>
      <strong id={`${id}-heading`} className="ui-help-popover__heading">{label}</strong>
      <div id={`${id}-body`} className="ui-help-popover__body">{children}</div>
    </div>
  );
  return (
    <>
      <button
        {...triggerProps}
        type="button"
        className="ui-context-help"
        aria-label={label}
        aria-describedby={open ? `${id}-body` : undefined}
        title={label}
      >
        <span aria-hidden="true">!</span>
      </button>
      {container ? createPortal(content, container) : content}
    </>
  );
};

/** Present optional help with the same circled-! affordance in either desktop layout. */
export const ContextHelp = ({ label, children }: { label: string; children: ReactNode }) => (
  <ContextHelpPopover label={label}>{children}</ContextHelpPopover>
);

export interface PanelProps {
  id?: string;
  title?: ReactNode;
  description?: ReactNode;
  /** Background explanation shown on demand in Compact. */
  guidance?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  tone?: "default" | "raised";
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const Panel = ({
  id,
  title,
  description,
  guidance,
  actions,
  children,
  className,
  tone = "default",
  shortcut,
}: PanelProps) => {
  const headingId = useId();
  const helpLabel = typeof title === "string"
    ? (title.startsWith("About ") ? title : `About ${title}`)
    : "About this section";
  const guidanceContent = typeof guidance === "string"
    ? <p className="ui-field__hint">{guidance}</p>
    : guidance;
  return (
    <section
      id={id}
      className={cx("ui-panel", tone === "raised" && "ui-panel--raised", className)}
      aria-labelledby={title ? headingId : undefined}
      data-shortcut={shortcut}
    >
      {(title || actions) && (
        <header className="ui-panel__header">
          <div>
            {(title || guidance) && (
              <div className="ui-panel__heading-with-help">
                {title && (
                  <h2 id={headingId} className="ui-panel__title">{title}</h2>
                )}
                {guidance && <ContextHelp label={helpLabel}>{guidanceContent}</ContextHelp>}
              </div>
            )}
            {description && <p className="ui-panel__description">{description}</p>}
          </div>
          {actions && <div className="ui-panel__actions">{actions}</div>}
        </header>
      )}
      <div className="ui-panel__body">{children}</div>
    </section>
  );
};

/** Align leading context and trailing actions inside one shared toolbar row. */
export const Toolbar = ({
  label,
  children,
  actions,
  className,
  role = "group",
}: {
  label: string;
  children?: ReactNode;
  actions?: ReactNode;
  className?: string;
  role?: "group" | "toolbar";
}) => (
  <div className={cx("ui-toolbar", className)} role={role} aria-label={label}>
    {children && <div className="ui-toolbar__leading">{children}</div>}
    {actions && <div className="ui-toolbar__actions ui-actions-end">{actions}</div>}
  </div>
);

export const Badge = ({
  tone = "neutral",
  children,
  className,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
}) => (
  <span className={cx("ui-badge", `ui-tone--${tone}`, className)}>
    {typeof children === "string" ? <TruncatedText text={children} maxChars={36} /> : children}
  </span>
);

const statusTones: ReadonlyMap<string, Tone> = new Map<string, Tone>([
  ...["active", "completed", "configured", "connected", "enabled", "imported", "installed", "ok", "pass",
    "reachable", "ready", "saved", "supported", "up", "updated", "valid"].map((state) => [state, "success"] as const),
  ...["blocked", "error", "fail", "failed", "invalid", "offline", "unavailable"].map((state) => [state, "danger"] as const),
  ...["pending", "queued", "running", "starting", "stopping", "reconnecting", "unimplemented", "unknown", "unsaved",
    "unsupported"].map((state) => [state, "warning"] as const),
  ...["cancelled", "disabled", "disconnected", "down", "idle", "inactive", "missing", "never updated",
    "not configured", "skipped", "unchanged"].map((state) => [state, "neutral"] as const),
]);

export const StatusBadge = ({ status, tone }: { status: string; tone?: Tone }) => {
  const resolvedTone = tone ?? statusTones.get(status.toLowerCase().replaceAll("_", " ").trim()) ?? "info";
  const label = status.replaceAll("_", " ");
  return (
    <span className={cx("ui-status", `ui-tone--${resolvedTone}`)}>
      <span className="ui-status__dot" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
};

export interface FieldProps {
  label: string;
  htmlFor?: string;
  hint?: ReactNode;
  /** Keep action requirements and safety warnings visible in Compact. */
  essentialHint?: boolean;
  error?: ReactNode;
  required?: boolean;
  children: ReactNode;
  className?: string;
}

export const Field = ({ label, htmlFor, hint, essentialHint, error, required, children, className }: FieldProps) => {
  const labelContent = (
    <label className="ui-field__label" htmlFor={htmlFor}>
      {label}
      {required && <span aria-hidden="true"> *</span>}
    </label>
  );
  const hintContent = hint && !error ? (
    <p className="ui-field__hint" id={htmlFor ? `${htmlFor}-hint` : undefined}>
      {hint}
    </p>
  ) : null;
  const optionalHelp = hintContent && !essentialHint;
  return (
    <div className={cx("ui-field", Boolean(error) && "ui-field--error", className)}>
      {optionalHelp ? <div className="ui-help-row">
        {labelContent}
        <ContextHelp label={`Help for ${label}`}>{hintContent}</ContextHelp>
      </div> : labelContent}
      {children}
      {!optionalHelp && hintContent}
      {error && (
        <p className="ui-field__error" role="alert" id={htmlFor ? `${htmlFor}-error` : undefined}>
          {error}
        </p>
      )}
    </div>
  );
};

export interface TextFieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  hint?: ReactNode;
  essentialHint?: boolean;
  error?: ReactNode;
  ltr?: boolean;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const TextField = ({ label, hint, essentialHint, error, ltr, id, required, className, shortcut, ...rest }: TextFieldProps) => {
  const generated = useId();
  const inputId = id ?? `field-${generated}`;
  const describedBy = error
    ? `${inputId}-error`
    : hint && essentialHint
      ? `${inputId}-hint`
      : undefined;
  return (
    <Field label={label} htmlFor={inputId} hint={hint} essentialHint={essentialHint}
      error={error} required={required} className={className}>
      <input
        id={inputId}
        className="ui-input"
        dir={ltr ? "ltr" : undefined}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
        data-shortcut={shortcut}
        required={required}
        {...rest}
      />
    </Field>
  );
};

export interface TextAreaFieldProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label: string;
  hint?: ReactNode;
  essentialHint?: boolean;
  error?: ReactNode;
  ltr?: boolean;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const TextAreaField = ({
  label,
  hint,
  essentialHint,
  error,
  ltr,
  id,
  required,
  className,
  shortcut,
  ...rest
}: TextAreaFieldProps) => {
  const generated = useId();
  const inputId = id ?? `field-${generated}`;
  const describedBy = error
    ? `${inputId}-error`
    : hint && essentialHint
      ? `${inputId}-hint`
      : undefined;
  return (
    <Field label={label} htmlFor={inputId} hint={hint} essentialHint={essentialHint}
      error={error} required={required} className={className}>
      <textarea
        id={inputId}
        className="ui-input ui-textarea"
        dir={ltr ? "ltr" : undefined}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
        data-shortcut={shortcut}
        required={required}
        {...rest}
      />
    </Field>
  );
};

export interface SelectFieldProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label: string;
  hint?: ReactNode;
  essentialHint?: boolean;
  error?: ReactNode;
  children: ReactNode;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const SelectField = ({
  label,
  hint,
  essentialHint,
  error,
  children,
  id,
  required,
  className,
  shortcut,
  ...rest
}: SelectFieldProps) => {
  const generated = useId();
  const inputId = id ?? `field-${generated}`;
  const describedBy = error
    ? `${inputId}-error`
    : hint && essentialHint
      ? `${inputId}-hint`
      : undefined;
  return (
    <Field label={label} htmlFor={inputId} hint={hint} essentialHint={essentialHint}
      error={error} required={required} className={className}>
      <select id={inputId} className="ui-input ui-select" aria-invalid={error ? true : undefined}
        aria-describedby={describedBy} data-shortcut={shortcut} required={required} {...rest}>
        {children}
      </select>
    </Field>
  );
};

export const Switch = ({
  checked,
  onChange,
  label,
  hint,
  essentialHint,
  disabled,
  shortcut,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  hint?: string;
  essentialHint?: boolean;
  disabled?: boolean;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}) => {
  const id = useId();
  const { switchLabels } = useDesktopLayout();
  const labelContent = <label id={`${id}-label`} className="ui-switch__label" htmlFor={`${id}-switch`}>{label}</label>;
  const stateLabel = <span className="ui-switch__state" aria-hidden="true">{checked ? "On" : "Off"}</span>;
  const hintContent = hint && <p className="ui-field__hint">{hint}</p>;
  return (
    <div className="ui-switch-row">
      {hintContent && !essentialHint ? <div className="ui-help-row">
        {labelContent}
        <ContextHelp label={`Help for ${label}`}>{hintContent}</ContextHelp>
      </div> : <div>{labelContent}{hintContent}</div>}
      <span className="ui-switch-control">
        {switchLabels === "left" && stateLabel}
        <button
          id={`${id}-switch`}
          type="button"
          role="switch"
          aria-checked={checked}
          aria-labelledby={`${id}-label`}
          className={cx("ui-switch", checked && "ui-switch--on")}
          data-shortcut={shortcut}
          disabled={disabled}
          onClick={() => onChange(!checked)}
        >
          <span className="ui-switch__track" aria-hidden="true">
            <span className="ui-switch__thumb" />
          </span>
        </button>
        {switchLabels === "right" && stateLabel}
      </span>
    </div>
  );
};

export interface TabItem {
  id: string;
  label: string;
  content: ReactNode;
  disabled?: boolean;
  /** Page-shortcut target key rendered as `data-shortcut` on the tab button. */
  shortcut?: string;
  /** Optional grouping label for vertical section rails. */
  group?: string;
  /** Optional semantic icon for section navigation. */
  icon?: IconName;
}

/** Move focus and selection within a horizontal or vertical tab list. */
export const moveTabSelection = (event: ReactKeyboardEvent<HTMLElement>) => {
  const { key, currentTarget, target } = event;
  if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const orientation = currentTarget.getAttribute?.("aria-orientation") === "vertical"
    ? "vertical"
    : "horizontal";
  const previousKey = orientation === "vertical" ? "ArrowUp" : "ArrowLeft";
  const nextKey = orientation === "vertical" ? "ArrowDown" : "ArrowRight";
  if (key !== previousKey && key !== nextKey && key !== "Home" && key !== "End") return;
  const tabs = Array.from(currentTarget.querySelectorAll<HTMLButtonElement>(
    '[role="tab"]:not(:disabled):not([aria-disabled="true"])',
  ));
  const index = tabs.findIndex((tab) => tab === target);
  if (index < 0) return;
  const rtl = orientation === "horizontal" && getComputedStyle(currentTarget).direction === "rtl";
  const forward = key === nextKey;
  const step = (forward !== rtl) ? 1 : -1;
  const next = key === "Home" ? tabs[0] : key === "End" ? tabs.at(-1)
    : tabs[(index + step + tabs.length) % tabs.length];
  if (!next) return;
  event.preventDefault();
  next.focus();
  next.click();
};

export const Tabs = ({
  tabs,
  active,
  onChange,
  ariaLabel = "Sections",
  keepMounted = false,
  orientation = "horizontal",
}: {
  tabs: TabItem[];
  active: string;
  onChange: (id: string) => void;
  ariaLabel?: string;
  keepMounted?: boolean;
  orientation?: "horizontal" | "vertical";
}) => {
  const id = useId();
  const activeTab = tabs.find((tab) => tab.id === active) ?? tabs[0];
  const vertical = orientation === "vertical";
  const groups: Array<{ label?: string; tabs: TabItem[] }> = [];
  for (const tab of tabs) {
    const previous = groups.at(-1);
    if (previous && previous.label === tab.group) previous.tabs.push(tab);
    else groups.push({ label: tab.group, tabs: [tab] });
  }
  const renderTab = (tab: TabItem) => {
    const selected = tab.id === activeTab?.id;
    return (
      <button
        key={tab.id}
        type="button"
        role="tab"
        id={`${id}-${tab.id}-tab`}
        aria-selected={selected}
        aria-controls={`${id}-${tab.id}-panel`}
        tabIndex={selected ? 0 : -1}
        disabled={tab.disabled}
        data-shortcut={tab.shortcut}
        className={cx("ui-tabs__tab", selected && "ui-tabs__tab--active")}
        onClick={() => onChange(tab.id)}
      >
        {tab.icon && <Icon name={tab.icon} size={18} />}
        {tab.label}
      </button>
    );
  };
  return (
    <div className={cx("ui-tabs", vertical && "ui-tabs--vertical")}>
      {vertical && (
        <div className="ui-tabs__picker">
          <label className="ui-field__label" htmlFor={`${id}-section-select`}>Section</label>
          <select
            id={`${id}-section-select`}
            className="ui-input ui-select"
            aria-label={`${ariaLabel} selector`}
            data-ui-tab-picker=""
            value={activeTab?.id ?? ""}
            onChange={(event) => onChange(event.target.value)}
          >
            {groups.map((group, index) => group.label ? (
              <optgroup key={`${group.label}-${index}`} label={group.label}>
                {group.tabs.map((tab) => (
                  <option key={tab.id} value={tab.id} disabled={tab.disabled} data-tab-shortcut={tab.shortcut}>{tab.label}</option>
                ))}
              </optgroup>
            ) : group.tabs.map((tab) => (
              <option key={tab.id} value={tab.id} disabled={tab.disabled} data-tab-shortcut={tab.shortcut}>{tab.label}</option>
            )))}
          </select>
        </div>
      )}
      <div className="ui-tabs__body">
        {vertical ? (
          <div className="ui-tabs__rail">
            <div className="ui-tabs__list" role="tablist" aria-label={ariaLabel} aria-orientation="vertical" onKeyDown={moveTabSelection}>
              {groups.map((group, index) => (
                <div className="ui-tabs__group" role="presentation" key={`${group.label ?? "group"}-${index}`}>
                  {group.label && <p className="ui-tabs__group-label">{group.label}</p>}
                  {group.tabs.map(renderTab)}
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="ui-tabs__list" role="tablist" aria-label={ariaLabel} aria-orientation="horizontal" onKeyDown={moveTabSelection}>
            {tabs.map(renderTab)}
          </div>
        )}
        <div className="ui-tabs__panels">
          {tabs.map((tab) => {
            const selected = tab.id === activeTab?.id;
            return (
              <div
                key={tab.id}
                role="tabpanel"
                id={`${id}-${tab.id}-panel`}
                aria-labelledby={`${id}-${tab.id}-tab`}
                className="ui-tabs__panel"
                hidden={!selected}
              >
                {selected || keepMounted ? tab.content : null}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};

/** Keep dismissal and workflow actions at opposite ends of a dialog. */
export const DialogActions = ({ dismiss, actions }: { dismiss?: ReactNode; actions: ReactNode }) => (
  <div className="ui-dialog-actions">
    {dismiss && <div className="ui-dialog-actions__dismiss">{dismiss}</div>}
    <div className="ui-dialog-actions__primary">{actions}</div>
  </div>
);

/** Return the next focusable dialog stop while wrapping Tab and Shift+Tab. */
export const nextDialogTabIndex = (
  currentIndex: number,
  count: number,
  backwards: boolean,
): number => {
  if (count <= 0) return -1;
  if (currentIndex < 0) return backwards ? count - 1 : 0;
  const step = backwards ? -1 : 1;
  return (currentIndex + step + count) % count;
};

// Conditional owners may clear their model immediately (including after a successful
// operation). Keep only the last committed element tree for the bounded visual exit.
// The Dialog consumes this context and becomes inert immediately; no business callback
// is delayed by the motion.
const DialogExitContext = createContext(false);

export const DialogPresence = ({ present, children }: { present: boolean; children: ReactNode }) => {
  const parentExiting = useContext(DialogExitContext);
  const [retained, setRetained] = useState<ReactNode>(present ? children : null);
  if (present && retained !== children) setRetained(children);
  useEffect(() => {
    if (present || retained == null) return;
    if (reducedMotionActive()) {
      setRetained(null);
      return;
    }
    const timer = window.setTimeout(() => setRetained(null), DIALOG_EXIT_MS);
    return () => window.clearTimeout(timer);
  }, [present, retained]);
  return (
    <DialogExitContext.Provider value={parentExiting || !present}>
      {present ? children : retained}
    </DialogExitContext.Provider>
  );
};

export const Dialog = ({
  open: requestedOpen,
  title,
  guidance,
  children,
  footer,
  onClose,
  size = "default",
  className,
}: {
  open: boolean;
  title: string;
  guidance?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
  size?: "default" | "wide";
  className?: string;
}) => {
  const ownerExiting = useContext(DialogExitContext);
  const open = requestedOpen && !ownerExiting;
  const titleId = useId();
  const { layout } = useDesktopLayout();
  const dialogRef = useRef<HTMLDivElement>(null);
  const backdropPressRef = useRef(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const [displayed, setDisplayed] = useState(open);
  const view = { title, guidance, children, footer, size, className };
  const [lastView, setLastView] = useState<typeof view | null>(open ? view : null);
  if (open && (!lastView || lastView.title !== title || lastView.guidance !== guidance
    || lastView.children !== children || lastView.footer !== footer
    || lastView.size !== size || lastView.className !== className)) {
    setLastView(view);
  }
  const visibleView = !open && lastView ? lastView : view;
  useEffect(() => {
    if (open) {
      setDisplayed(true);
      return;
    }
    if (!displayed) return;
    const timer = window.setTimeout(
      () => { setDisplayed(false); setLastView(null); },
      reducedMotionActive() ? 0 : DIALOG_EXIT_MS,
    );
    return () => window.clearTimeout(timer);
  }, [open, displayed]);
  const closing = !open && displayed;
  useEffect(() => {
    if (!open) return;
    const previouslyFocused =
      typeof document !== "undefined" && document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    const onKey = (event: KeyboardEvent) => {
      const dialogs = document.querySelectorAll("[data-ui-dialog]");
      if (dialogs[dialogs.length - 1] !== dialogRef.current) return;
      if (event.key === "Escape") {
        onCloseRef.current();
        return;
      }
      if (event.key !== "Tab") return;
      const root = dialogRef.current;
      if (!root) return;
      const focusable = Array.from(
        root.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), summary, [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((element) => element.getAttribute("aria-hidden") !== "true" && element.getClientRects().length > 0);
      event.preventDefault();
      if (focusable.length === 0) {
        root.focus();
        return;
      }
      const currentIndex = focusable.indexOf(document.activeElement as HTMLElement);
      const nextIndex = nextDialogTabIndex(currentIndex, focusable.length, event.shiftKey);
      focusable[Math.max(0, nextIndex)]?.focus();
    };
    document.addEventListener("keydown", onKey);
    dialogRef.current?.focus();
    return () => {
      document.removeEventListener("keydown", onKey);
      previouslyFocused?.focus();
    };
  }, [open]);
  if (!open && !displayed) return null;
  const guidanceText = visibleView.guidance && <p className="ui-field__hint">{visibleView.guidance}</p>;
  const heading = (
    <div className={cx("ui-dialog__heading", Boolean(guidanceText) && "ui-help-row")}>
      <h2 id={titleId}>{visibleView.title}</h2>
      {guidanceText && <ContextHelp label={`About ${visibleView.title}`}>{guidanceText}</ContextHelp>}
    </div>
  );
  return (
    <div
      className="ui-dialog-backdrop"
      data-layout={layout}
      data-closing={closing ? "true" : undefined}
      aria-hidden={closing ? true : undefined}
      inert={closing ? true : undefined}
      role="presentation"
      onPointerDown={(event) => {
        backdropPressRef.current = event.target === event.currentTarget;
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget && backdropPressRef.current) {
          onCloseRef.current();
        }
        backdropPressRef.current = false;
      }}
    >
      <div
        ref={dialogRef}
        data-ui-dialog={closing ? undefined : ""}
        className={cx("ui-dialog", visibleView.size === "wide" && "ui-dialog--wide", visibleView.className)}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
      >
        <header className="ui-dialog__header">
          {heading}
          <IconButton label="Close dialog" icon={<Icon name="x" size={18} />} onClick={onClose} />
        </header>
        <div className="ui-dialog__body">
          {visibleView.children}
        </div>
        {visibleView.footer && <footer className="ui-dialog__footer">{visibleView.footer}</footer>}
      </div>
    </div>
  );
};

export const EmptyState = ({
  title,
  description,
  action,
}: {
  title: string;
  description?: ReactNode;
  action?: ReactNode;
}) => (
  <div className="ui-empty">
    <p className="ui-empty__title">{title}</p>
    {description && <p className="ui-empty__description">{description}</p>}
    {action && <div className="ui-empty__action">{action}</div>}
  </div>
);

export const ErrorBanner = ({ message, action }: { message: ReactNode; action?: ReactNode }) => (
  <div className="ui-error-banner" role="alert">
    <div>{message}</div>
    {action}
  </div>
);

export const Spinner = ({ label = "Loading", inline = false }: { label?: string; inline?: boolean }) => (
  <span role="status" aria-live="polite" className={cx("ui-spinner", inline && "ui-spinner--inline")}>
    <span className="ui-spinner__disc" aria-hidden="true" />
    <span className={inline ? "ui-visually-hidden" : "ui-spinner__label"}>{label}</span>
  </span>
);

export const ProgressBar = ({
  value,
  max = 100,
  label,
}: {
  value: number;
  max?: number;
  label: string;
}) => {
  const safeMax = max > 0 ? max : 100;
  const clamped = Math.max(0, Math.min(value, safeMax));
  const percent = Math.round((clamped / safeMax) * 100);
  return (
    <div className="ui-progress">
      <div className="ui-progress__meta">
        <span>{label}</span>
        <span dir="ltr">{percent}%</span>
      </div>
      <div
        className="ui-progress__track"
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={safeMax}
        aria-valuenow={clamped}
      >
        <div className="ui-progress__fill" style={{ inlineSize: `${percent}%` }} />
      </div>
    </div>
  );
};

export const LiveRegion = ({
  message,
  assertive = false,
}: {
  message: string;
  assertive?: boolean;
}) => (
  <div
    className="ui-visually-hidden"
    role="status"
    aria-live={assertive ? "assertive" : "polite"}
    aria-atomic="true"
  >
    {message}
  </div>
);

export const InlineCode = ({ children }: { children: ReactNode }) => (
  <code className="ui-code" dir="ltr">
    {children}
  </code>
);

export const KeyValue = ({ label, children }: { label: string; children: ReactNode }) => (
  <div className="ui-kv">
    <dt>{label}</dt>
    <dd>
      {typeof children === "string" || typeof children === "number" ? (
        <TruncatedText text={String(children)} maxChars={64} />
      ) : (
        children
      )}
    </dd>
  </div>
);
