import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider, createTranslator, formatBytes, formatDuration, formatNumber, ltrValueProps, resolveDirection } from "./i18n";

describe("internationalization and RTL foundation", () => {
  it("resolves direction from the English locale and explicit preference", () => {
    expect(resolveDirection("en", "auto")).toBe("ltr");
    expect(resolveDirection("en", "rtl")).toBe("rtl");
    expect(resolveDirection("en", "ltr")).toBe("ltr");
  });

  it("translates English with interpolation and fallbacks", () => {
    const en = createTranslator("en");
    expect(en("nav.profiles")).toBe("Profiles");
    expect(en("missing.key")).toBe("missing.key");
    expect(en("hello {name}", { name: "Alex" })).toBe("hello Alex");
  });

  it("formats numbers, bytes and durations and keeps technical values LTR", () => {
    expect(formatNumber(1234, "en")).toBe("1,234");
    expect(formatBytes(1536, "en")).toBe("1.5 KiB");
    expect(formatDuration(3661, "en")).toBe("1h 1m");
    expect(formatDuration(62, "en")).toBe("1m 2s");
    expect(formatDuration(42, "en")).toBe("42s");
    expect(ltrValueProps.dir).toBe("ltr");
  });

  it("keeps the English document wrapper and honors an explicit RTL direction", () => {
    const rtl = renderToStaticMarkup(
      <I18nProvider initialLanguage="en" initialDirection="rtl">
        <p>content</p>
      </I18nProvider>,
    );
    expect(rtl).toContain('lang="en"');
    expect(rtl).toContain('dir="rtl"');
    const ltr = renderToStaticMarkup(
      <I18nProvider initialLanguage="en" initialDirection="ltr">
        <p>content</p>
      </I18nProvider>,
    );
    expect(ltr).toContain('dir="ltr"');
  });
});
