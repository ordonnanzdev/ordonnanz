import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { SubscriptionsPanel, filterSummary, formatInterval, parsePatternList } from "./SubscriptionsPanel";

const initial = {
  subscriptions: [
    {
      name: "provider",
      url_hash: "sha256:abc",
      interval_secs: 1800,
      enabled: true,
      allow_private: false,
      filters: { include: ["p-*"], exclude: ["skip"], protocols: ["trojan"] },
      status: "updated",
      last_checked_at: 1,
      last_revision: 2,
      profile_count: 2,
      profile_ids: ["p-1", "p-2"],
      last_error: null,
    },
    {
      name: "broken",
      url_hash: "sha256:def",
      interval_secs: 60,
      enabled: false,
      allow_private: true,
      filters: { include: [], exclude: [], protocols: [] },
      status: "error",
      last_checked_at: 2,
      last_revision: 0,
      profile_count: 0,
      profile_ids: [],
      last_error: "subscription body is malformed",
    },
  ],
};

describe("subscriptions panel inside profiles", () => {
  it("formats intervals, pattern lists and filter summaries", () => {
    expect(formatInterval(60)).toBe("1m");
    expect(formatInterval(7200)).toBe("2h");
    expect(formatInterval(172800)).toBe("2d");
    expect(parsePatternList(" a, b ,, c ")).toEqual(["a", "b", "c"]);
    expect(filterSummary({ include: ["p-*"], exclude: [], protocols: ["trojan"] })).toContain("protocols: trojan");
    expect(filterSummary({ include: [], exclude: [], protocols: [] })).toBe("No filters");
  });

  it("renders subscription cards, states, redacted errors, update/cancel/delete controls and add form", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SubscriptionsPanel initial={initial} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("Subscription provider");
    expect(html).toContain("sha256:abc");
    expect(html).toContain("Update now");
    expect(html).toContain("Cancel update");
    expect(html).toContain("subscription body is malformed");
    expect(html).toContain("p-1");
    expect(html).toContain("exclude: skip");
    expect(html).toContain("Add subscription");
    expect(html).toContain("Allow private/loopback destinations");
    expect(html).toContain("Stored only in owner-only daemon state");
    expect(html).toContain("creates its own group and fetches profiles");
  });

  it("renders the empty state when no subscriptions exist", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <SubscriptionsPanel initial={{ subscriptions: [] }} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("No subscriptions yet");
  });
});
