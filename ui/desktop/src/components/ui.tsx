import { TruncatedText } from "./TruncatedText";
import {
  useEffect,
  useId,
  useRef,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
  type Ref,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";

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
    <span>{children}</span>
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

export interface PanelProps {
  id?: string;
  title?: ReactNode;
  description?: ReactNode;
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
  actions,
  children,
  className,
  tone = "default",
  shortcut,
}: PanelProps) => {
  const headingId = useId();
  const renderedTitle =
    typeof title === "string" ? <TruncatedText text={title} maxChars={64} /> : title;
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
            {title && (
              <h2 id={headingId} className="ui-panel__title">
                {renderedTitle}
              </h2>
            )}
            {description && (
              <p className="ui-panel__description">
                {typeof description === "string" ? (
                  <TruncatedText text={description} maxChars={120} />
                ) : (
                  description
                )}
              </p>
            )}
          </div>
          {actions && <div className="ui-panel__actions">{actions}</div>}
        </header>
      )}
      <div className="ui-panel__body">{children}</div>
    </section>
  );
};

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
  ...["pending", "queued", "running", "starting", "stopping", "unimplemented", "unknown", "unsaved",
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
  error?: ReactNode;
  required?: boolean;
  children: ReactNode;
  className?: string;
}

export const Field = ({ label, htmlFor, hint, error, required, children, className }: FieldProps) => (
  <div className={cx("ui-field", Boolean(error) && "ui-field--error", className)}>
    <label className="ui-field__label" htmlFor={htmlFor}>
      {label}
      {required && <span aria-hidden="true"> *</span>}
    </label>
    {children}
    {hint && !error && (
      <p className="ui-field__hint">
        {typeof hint === "string" ? <TruncatedText text={hint} maxChars={120} /> : hint}
      </p>
    )}
    {error && (
      <p className="ui-field__error" role="alert">
        {typeof error === "string" ? <TruncatedText text={error} maxChars={120} /> : error}
      </p>
    )}
  </div>
);

export interface TextFieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  hint?: ReactNode;
  error?: ReactNode;
  ltr?: boolean;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const TextField = ({ label, hint, error, ltr, id, required, className, shortcut, ...rest }: TextFieldProps) => {
  const generated = useId();
  const inputId = id ?? `field-${generated}`;
  const describedBy = error
    ? `${inputId}-error`
    : hint
      ? `${inputId}-hint`
      : undefined;
  return (
    <Field label={label} htmlFor={inputId} hint={hint} error={error} required={required} className={className}>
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
  error?: ReactNode;
  ltr?: boolean;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const TextAreaField = ({
  label,
  hint,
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
  return (
    <Field label={label} htmlFor={inputId} hint={hint} error={error} required={required} className={className}>
      <textarea
        id={inputId}
        className="ui-input ui-textarea"
        dir={ltr ? "ltr" : undefined}
        aria-invalid={error ? true : undefined}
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
  error?: ReactNode;
  children: ReactNode;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}

export const SelectField = ({
  label,
  hint,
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
  return (
    <Field label={label} htmlFor={inputId} hint={hint} error={error} required={required} className={className}>
      <select id={inputId} className="ui-input ui-select" aria-invalid={error ? true : undefined} data-shortcut={shortcut} required={required} {...rest}>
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
  disabled,
  shortcut,
  showState = false,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  hint?: string;
  disabled?: boolean;
  showState?: boolean;
  /** Page-shortcut target key rendered as `data-shortcut`. */
  shortcut?: string;
}) => {
  const id = useId();
  return (
    <div className="ui-switch-row">
      <div>
        <label id={`${id}-label`} className="ui-switch__label" htmlFor={`${id}-switch`}>
          {label}
        </label>
        {hint && (
          <p className="ui-field__hint">
            <TruncatedText text={hint} maxChars={120} />
          </p>
        )}
      </div>
      <span className="ui-switch-control">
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
          <span className="ui-switch__thumb" aria-hidden="true" />
        </button>
        {showState && <span className="ui-switch__state" aria-hidden="true">{checked ? "On" : "Off"}</span>}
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
}

/** Move focus and selection within a horizontal tab list. */
export const moveTabSelection = (event: ReactKeyboardEvent<HTMLElement>) => {
  const { key, currentTarget, target } = event;
  if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  if (key !== "ArrowLeft" && key !== "ArrowRight" && key !== "Home" && key !== "End") return;
  const tabs = Array.from(currentTarget.querySelectorAll<HTMLButtonElement>(
    '[role="tab"]:not(:disabled):not([aria-disabled="true"])',
  ));
  const index = tabs.findIndex((tab) => tab === target);
  if (index < 0) return;
  const rtl = getComputedStyle(currentTarget).direction === "rtl";
  const step = (key === "ArrowRight") !== rtl ? 1 : -1;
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
}: {
  tabs: TabItem[];
  active: string;
  onChange: (id: string) => void;
  ariaLabel?: string;
  keepMounted?: boolean;
}) => {
  const id = useId();
  const activeTab = tabs.find((tab) => tab.id === active) ?? tabs[0];
  return (
    <div className="ui-tabs">
      <div className="ui-tabs__list" role="tablist" aria-label={ariaLabel} onKeyDown={moveTabSelection}>
        {tabs.map((tab) => {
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
              {tab.label}
            </button>
          );
        })}
      </div>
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
  );
};

/** Keep dismissal and workflow actions at opposite ends of a dialog. */
export const DialogActions = ({ dismiss, actions }: { dismiss?: ReactNode; actions: ReactNode }) => (
  <div className="ui-dialog-actions">
    {dismiss && <div className="ui-dialog-actions__dismiss">{dismiss}</div>}
    <div className="ui-dialog-actions__primary">{actions}</div>
  </div>
);

export const Dialog = ({
  open,
  title,
  children,
  footer,
  onClose,
  size = "default",
  className,
}: {
  open: boolean;
  title: string;
  children: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
  size?: "default" | "wide";
  className?: string;
}) => {
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const backdropPressRef = useRef(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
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
      if (focusable.length === 0) {
        event.preventDefault();
        root.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && (document.activeElement === first || document.activeElement === root)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    dialogRef.current?.focus();
    return () => {
      document.removeEventListener("keydown", onKey);
      previouslyFocused?.focus();
    };
  }, [open]);
  if (!open) return null;
  return (
    <div
      className="ui-dialog-backdrop"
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
        data-ui-dialog=""
        className={cx("ui-dialog", size === "wide" && "ui-dialog--wide", className)}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
      >
        <header className="ui-dialog__header">
          <h2 id={titleId}>
            <TruncatedText text={title} maxChars={64} />
          </h2>
          <IconButton label="Close dialog" icon={<span aria-hidden="true">×</span>} onClick={onClose} />
        </header>
        <div className="ui-dialog__body">{children}</div>
        {footer && <footer className="ui-dialog__footer">{footer}</footer>}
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
    <p className="ui-empty__title">
      <TruncatedText text={title} maxChars={64} />
    </p>
    {description && (
      <p className="ui-empty__description">
        {typeof description === "string" ? (
          <TruncatedText text={description} maxChars={120} />
        ) : (
          description
        )}
      </p>
    )}
    {action && <div className="ui-empty__action">{action}</div>}
  </div>
);

export const ErrorBanner = ({ message, action }: { message: ReactNode; action?: ReactNode }) => (
  <div className="ui-error-banner" role="alert">
    <div>
      {typeof message === "string" ? (
        <TruncatedText text={message} maxChars={110} />
      ) : (
        message
      )}
    </div>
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
