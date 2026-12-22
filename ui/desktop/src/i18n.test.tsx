import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider, createTranslator, formatBytes, formatDuration, formatNumber, ltrValueProps, resolveDirection } from "./i18n";

describe("internationalization and RTL foundation", () => {
  it("resolves direction from locale and explicit preference", () => {
    expect(resolveDirection("fa", "auto")).toBe("rtl");
    expect(resolveDirection("en", "auto")).toBe("ltr");
    expect(resolveDirection("en", "rtl")).toBe("rtl");
    expect(resolveDirection("fa", "ltr")).toBe("ltr");
  });

  it("translates English and Persian with interpolation and fallbacks", () => {
    const en = createTranslator("en");
    const fa = createTranslator("fa");
    expect(en("nav.profiles")).toBe("Profiles");
    expect(fa("nav.profiles")).toBe("پروفایل‌ها");
    expect(fa("missing.key")).toBe("missing.key");
    expect(en("hello {name}", { name: "Alex" })).toBe("hello Alex");
  });

  it("formats numbers, bytes and durations per locale and keeps technical values LTR", () => {
    expect(formatNumber(1234, "en")).toBe("1,234");
    expect(formatNumber(1234, "fa")).not.toBe("1234");
    expect(formatBytes(1536, "en")).toBe("1.5 KiB");
    expect(formatDuration(3661, "en")).toBe("1h 1m");
    expect(formatDuration(62, "en")).toBe("1m 2s");
    expect(formatDuration(42, "en")).toBe("42s");
    expect(ltrValueProps.dir).toBe("ltr");
  });

  it("renders an RTL document wrapper with translated labels", () => {
    const html = renderToStaticMarkup(
      <I18nProvider initialLanguage="fa" initialDirection="auto">
        <p>content</p>
      </I18nProvider>,
    );
    expect(html).toContain('lang="fa"');
    expect(html).toContain('dir="rtl"');
    const ltr = renderToStaticMarkup(
      <I18nProvider initialLanguage="en" initialDirection="ltr">
        <p>content</p>
      </I18nProvider>,
    );
    expect(ltr).toContain('dir="ltr"');
  });
});
