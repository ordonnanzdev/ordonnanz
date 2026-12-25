import { I18nProvider } from "./i18n";
import { afterEach, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { NotificationCenter, formatNotificationTime, nextNotificationDialogOpen } from "./components/NotificationCenter";
import { inbox, notify } from "./notifications";

afterEach(inbox.clear);

it("updates the bell for repeated actions, read, removal and clear", () => {
  const bell = () => renderToStaticMarkup(<I18nProvider><NotificationCenter /></I18nProvider>);
  notify("Saved");
  notify("Saved");
  expect(bell()).toContain("2 unread");
  inbox.remove(inbox.snapshot()[1].id);
  expect(bell()).toContain("1 unread");
  inbox.read();
  expect(bell()).not.toContain("unread");
  expect(inbox.snapshot()[0].message).toBe("Saved");
  inbox.clear();
  expect(inbox.snapshot()).toHaveLength(0);
});

it("marks individual notifications read or unread without changing the rest", () => {
  notify("First");
  notify("Second");
  const [newest, oldest] = inbox.snapshot();
  inbox.setRead(newest.id, true);
  expect(inbox.snapshot().find((item) => item.id === newest.id)?.read).toBe(true);
  expect(inbox.snapshot().find((item) => item.id === oldest.id)?.read).toBe(false);
  inbox.setRead(newest.id, false);
  expect(inbox.snapshot().find((item) => item.id === newest.id)?.read).toBe(false);
});

it("toggles the notification dialog trigger and formats honest timestamps", () => {
  expect(nextNotificationDialogOpen(false)).toBe(true);
  expect(nextNotificationDialogOpen(true)).toBe(false);
  const now = Date.UTC(2026, 0, 10, 12, 0, 0);
  expect(formatNotificationTime(now - 10_000, now)).toBe("Just now");
  expect(formatNotificationTime(now - 5 * 60_000, now)).toBe("5 min ago");
  expect(formatNotificationTime(now - 3 * 60 * 60_000, now)).toBe("3 hr ago");
  expect(formatNotificationTime(now - 3 * 24 * 60 * 60_000, now)).toMatch(/Dec|Jan/);
});

it("retains the last 50 messages across sources in reverse order", () => {
  for (let i = 0; i < 50; i++) notify(String(i));
  notify("Reconnected", "vpn");
  notify(" ");
  expect(inbox.snapshot()).toHaveLength(50);
  expect(inbox.snapshot()[0].source).toBe("vpn");
  expect(inbox.snapshot()[49].message).toBe("1");
});
