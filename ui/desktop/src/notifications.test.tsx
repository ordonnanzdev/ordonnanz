import { I18nProvider } from "./i18n";
import { afterEach, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { NotificationCenter } from "./components/NotificationCenter";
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

it("retains the last 50 messages across sources in reverse order", () => {
  for (let i = 0; i < 50; i++) notify(String(i));
  notify("Reconnected", "vpn");
  notify(" ");
  expect(inbox.snapshot()).toHaveLength(50);
  expect(inbox.snapshot()[0].source).toBe("vpn");
  expect(inbox.snapshot()[49].message).toBe("1");
});
