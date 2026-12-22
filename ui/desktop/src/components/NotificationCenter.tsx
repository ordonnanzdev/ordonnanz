import { useEffect, useState, useSyncExternalStore } from "react";
import { useI18n } from "../i18n";
import { connectionNotifications } from "../bridge/client";
import { inbox, notify } from "../notifications";
import { Button, Dialog, DialogActions, IconButton } from "./ui";
import "./notifications.css";

const preference = "ordonnanz.desktop.systemAlerts";

function useSystemAlerts(fa: boolean) {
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
        const messages = await connectionNotifications(enabled, fa);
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
  }, [enabled, fa]);
  return { enabled, unavailable, toggle(next: boolean) {
    setEnabled(next);
    try { window.localStorage.setItem(preference, next ? "on" : "off"); }
    catch { /* Session-only when local storage is unavailable. */ }
  } };
}

export function NotificationCenter() {
  const fa = useI18n().language === "fa";
  const system = useSystemAlerts(fa);
  const title = fa ? "اعلان‌ها" : "Notifications";
  const items = useSyncExternalStore(inbox.subscribe, inbox.snapshot, inbox.snapshot);
  const unread = items.filter(item => !item.read).length;
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState<number>();
  const newest = items[0];
  useEffect(() => {
    if (!newest || newest.read || open) return;
    const remaining = newest.at + 4500 - Date.now();
    if (remaining <= 0) return;
    setPreview(newest.id);
    const timer = window.setTimeout(() => setPreview(undefined), remaining);
    return () => window.clearTimeout(timer);
  }, [newest, open]);

  return <>
    <button className="notice-bell" type="button" aria-haspopup="dialog" aria-expanded={open}
      aria-label={title + (unread ? (fa ? `، ${unread} خوانده‌نشده` : `, ${unread} unread`) : "")}
      title={title} onClick={() => { setPreview(undefined); setOpen(true); }}>
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor"
        strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M5 10a7 7 0 0 1 14 0c0 5 2 5 2 7H3c0-2 2-2 2-7ZM10 20q2 3 4 0" />
      </svg>
      {unread > 0 && <span>{unread}</span>}
    </button>
    <div role="status" aria-live="polite" aria-atomic="true">
      {!open && newest && preview === newest.id &&
        <div key={preview} className="notice-preview" dir="auto">{newest.message}</div>}
    </div>
    <Dialog open={open} title={title} onClose={() => setOpen(false)}
      footer={<DialogActions actions={<>
        <Button size="sm" disabled={!unread} onClick={inbox.read}>{fa ? "همه خوانده شدند" : "Mark all as read"}</Button>
        <Button size="sm" variant="ghost" disabled={!items.length} onClick={inbox.clear}>{fa ? "پاک کردن همه" : "Clear all"}</Button>
      </>} />}>
      <label className="notice-option">
        <input type="checkbox" checked={system.enabled} onChange={event => system.toggle(event.target.checked)} />
        {fa ? "اعلان‌های سیستم‌عامل" : "System notifications"}
      </label>
      <p className="ui-field__hint">{fa
        ? "برای تغییر شبکه و اتصال مجدد VPN، نمایش اعلان را در سیستم‌عامل مجاز کنید. پیام‌ها در برنامه هم می‌مانند."
        : "Allow notifications in system settings for network changes and VPN recovery. Messages stay here even when this is off."}</p>
      {system.unavailable && <p role="alert">{fa ? "دسترسی به اعلان‌های اتصال ممکن نیست." : "Connection alerts are unavailable."}</p>}
      {!items.length && <p className="notice-empty">{fa ? "هنوز اعلانی ندارید." : "No notifications yet."}</p>}
      <ol className="notice-list">
        {items.map(item => <li key={item.id} className={item.read ? "" : "is-unread"}>
          <div>
            <small>
              {!item.read && <span className="ui-visually-hidden">{fa ? "خوانده‌نشده" : "Unread"}</span>}
              {item.source === "vpn" ? "VPN" : "Ordonnanz"} · {" "}
              <time dateTime={new Date(item.at).toISOString()}>
                {new Date(item.at).toLocaleString(fa ? "fa-IR" : "en", { dateStyle: "short", timeStyle: "short" })}
              </time>
            </small>
            <p dir="auto">{item.message}</p>
          </div>
          <IconButton label={fa ? "حذف اعلان" : "Dismiss notification"} icon="×" onClick={() => inbox.remove(item.id)} />
        </li>)}
      </ol>
    </Dialog>
  </>;
}
