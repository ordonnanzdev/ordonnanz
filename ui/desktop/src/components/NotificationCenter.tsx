import { useEffect, useState, useSyncExternalStore } from "react";
import { connectionNotifications } from "../bridge/client";
import { inbox, notify } from "../notifications";
import { POPOVER_EXIT_MS, reducedMotionActive } from "./motion";
import { Icon } from "./Icon";
import { Badge, Button, Dialog, DialogActions, EmptyState, IconButton, Switch } from "./ui";
import "./notifications.css";

const preference = "ordonnanz.desktop.systemAlerts";

function useSystemAlerts() {
  const [enabled, setEnabled] = useState(() => {
    try { return window.localStorage.getItem(preference) !== "off"; }
    catch { return true; }
  });
  const [unavailable, setUnavailable] = useState(false);
  useEffect(() => {
    let alive = true;
    let busy = false;
    const collect = async () => {
      if (busy) return;
      busy = true;
      try {
        const messages = await connectionNotifications(enabled);
        // Draining is destructive. Keep messages even if the preference just changed.
        for (const message of messages) notify(message, "vpn");
        if (alive) setUnavailable(false);
      } catch {
        if (alive) setUnavailable(true);
      } finally { busy = false; }
    };
    void collect();
    const timer = window.setInterval(collect, 3000);
    return () => { alive = false; window.clearInterval(timer); };
  }, [enabled]);
  return { enabled, unavailable, toggle(next: boolean) {
    setEnabled(next);
    try { window.localStorage.setItem(preference, next ? "on" : "off"); }
    catch { /* Session-only when local storage is unavailable. */ }
  } };
}

export const formatNotificationTime = (at: number, now = Date.now()): string => {
  const seconds = Math.max(0, Math.floor((now - at) / 1000));
  if (seconds < 45) return "Just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} hr ago`;
  return new Date(at).toLocaleDateString("en", { month: "short", day: "numeric" });
};

/** The same bell trigger opens and closes the inbox on repeated activation. */
export const nextNotificationDialogOpen = (open: boolean): boolean => !open;

export function NotificationCenter() {
  const system = useSystemAlerts();
  const title = "Notifications";
  const items = useSyncExternalStore(inbox.subscribe, inbox.snapshot, inbox.snapshot);
  const unread = items.filter(item => !item.read).length;
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState<number>();
  const [previewClosing, setPreviewClosing] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const newest = items[0];
  useEffect(() => {
    if (!newest || newest.read || open) {
      setPreview(undefined);
      setPreviewClosing(false);
      return;
    }
    const remaining = newest.at + 4500 - Date.now();
    if (remaining <= 0) {
      setPreview(undefined);
      setPreviewClosing(false);
      return;
    }
    setPreview(newest.id);
    setPreviewClosing(false);
    let exitTimer: number | undefined;
    const timer = window.setTimeout(() => {
      if (reducedMotionActive()) {
        setPreview(undefined);
        setPreviewClosing(false);
        return;
      }
      setPreviewClosing(true);
      exitTimer = window.setTimeout(() => {
        setPreview(undefined);
        setPreviewClosing(false);
      }, POPOVER_EXIT_MS);
    }, remaining);
    return () => {
      window.clearTimeout(timer);
      if (exitTimer !== undefined) window.clearTimeout(exitTimer);
    };
  }, [newest, open]);
  useEffect(() => {
    if (!open) setConfirmClear(false);
  }, [open]);

  const close = () => {
    setConfirmClear(false);
    setOpen(false);
  };
  const toggleOpen = () => {
    setPreview(undefined);
    setPreviewClosing(false);
    setOpen(nextNotificationDialogOpen);
  };
  const footer = confirmClear ? (
    <DialogActions
      dismiss={<Button onClick={() => setConfirmClear(false)}>Cancel</Button>}
      actions={
        <Button variant="danger" onClick={() => {
          inbox.clear();
          setConfirmClear(false);
        }}>Clear all notifications</Button>
      }
    />
  ) : (
    <DialogActions
      dismiss={<Button onClick={close}>Close</Button>}
      actions={<>
        <Button size="sm" disabled={!unread} onClick={inbox.read}>Mark all as read</Button>
        <Button size="sm" variant="danger" disabled={!items.length} onClick={() => setConfirmClear(true)}>Clear all</Button>
      </>}
    />
  );

  return <>
    <button className="notice-bell" type="button" aria-haspopup="dialog" aria-expanded={open}
      aria-label={title + (unread ? `, ${unread} unread` : "")}
      title={title} onClick={(event) => {
        if (!open) event.currentTarget.focus({ preventScroll: true });
        toggleOpen();
      }}>
      <Icon name="bell" size={19} />
      {unread > 0 && <span className="notice-bell__count" aria-hidden="true">{unread > 99 ? "99+" : unread}</span>}
    </button>
    <div role="status" aria-live="polite" aria-atomic="true">
      {!open && newest && preview === newest.id &&
        <div key={preview} className={previewClosing ? "notice-preview notice-preview--closing" : "notice-preview"} dir="auto">
          <Icon name="bell" size={16} />
          <span>{newest.message}</span>
        </div>}
    </div>
    <Dialog open={open} title={title} onClose={close} className="notice-dialog"
      guidance="App messages and VPN alerts from this session stay here until you dismiss or clear them."
      footer={footer}>
      <div className="notice-summary">
        <div>
          <strong>{unread > 0 ? `${unread} unread` : "All caught up"}</strong>
          <p className="ui-field__hint">
            {items.length === 0 ? "No messages yet." : `${items.length} saved message${items.length === 1 ? "" : "s"} in this session.`}
          </p>
        </div>
        <Badge tone={unread > 0 ? "accent" : "neutral"}>{unread > 0 ? "Unread" : "Inbox clear"}</Badge>
      </div>
      <div className="notice-option">
        <Switch
          checked={system.enabled}
          onChange={system.toggle}
          label="System notifications"
          hint="Allow system alerts for network changes and VPN recovery. Messages still appear in this inbox when this is off."
        />
      </div>
      {system.unavailable && <p role="alert">Connection alerts are unavailable.</p>}
      {!items.length ? (
        <EmptyState
          title="No notifications yet"
          description="App messages and VPN alerts will appear here. Nothing is shown until a real event occurs."
        />
      ) : (
        <ol className="notice-list" aria-label="Notification inbox">
          {items.map(item => (
            <li key={item.id} className={item.read ? "notice-item" : "notice-item notice-item--unread"}>
              <span className="notice-item__icon" aria-hidden="true">
                <Icon name={item.source === "vpn" ? "shield" : "bell"} size={18} />
              </span>
              <div className="notice-item__body">
                <div className="notice-item__meta">
                  {!item.read
                    ? <Badge tone="info">Unread</Badge>
                    : <Badge>Read</Badge>}
                  <span>{item.source === "vpn" ? "VPN" : "Ordonnanz"}</span>
                  <time dateTime={new Date(item.at).toISOString()}
                    title={new Date(item.at).toLocaleString("en", { dateStyle: "medium", timeStyle: "short" })}>
                    {formatNotificationTime(item.at)}
                  </time>
                </div>
                <p dir="auto">{item.message}</p>
              </div>
              <div className="notice-item__actions">
                <IconButton
                  label={item.read ? "Mark notification unread" : "Mark notification read"}
                  icon={<Icon name={item.read ? "eye" : "check"} size={16} />}
                  onClick={() => inbox.setRead(item.id, !item.read)}
                />
                <IconButton
                  label="Dismiss notification"
                  icon={<Icon name="x" size={16} />}
                  onClick={() => inbox.remove(item.id)}
                />
              </div>
            </li>
          ))}
        </ol>
      )}
    </Dialog>
  </>;
}
