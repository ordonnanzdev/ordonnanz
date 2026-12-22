import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_TRUNCATE_LIMIT,
  TruncatedText,
  truncateText,
} from "./TruncatedText";
import { TOOLTIP_FADE_MS, TOOLTIP_GRACE_MS, TOOLTIP_SHOW_DELAY_MS } from "./Tooltip";

describe("length-limited text with custom tooltip", () => {
  it("keeps short text and truncates long text at grapheme boundaries", () => {
    expect(truncateText("work", 10)).toBe("work");
    expect(truncateText("Reality_Config_Very_Long_Profile_Name", 12)).toBe("Reality_Conf…");
    expect(truncateText("Hello 😀 test", 8)).toBe("Hello 😀 …");
    expect(truncateText("Hello 😀 test", 9)).toBe("Hello 😀 t…");
    expect(truncateText("line one\nline two", 9)).toBe("line one\n…");
    expect(truncateText("longer", 0)).toBe("longer");
    expect(Array.from(truncateText("x".repeat(DEFAULT_TRUNCATE_LIMIT + 5)))).toHaveLength(
      DEFAULT_TRUNCATE_LIMIT + 1,
    );
  });

  it("renders full text accessibly and marks character-truncated values", () => {
    const short = renderToStaticMarkup(<TruncatedText text="short value" maxChars={20} />);
    expect(short).toContain("short value");
    expect(short).not.toContain('data-truncated="true"');
    expect(short).not.toContain("tabindex");

    const longText = "Reality_Config_Demo_____100_GB__Gaming_Work_Don_t_Use_For_Download";
    const long = renderToStaticMarkup(<TruncatedText text={longText} maxChars={24} />);
    expect(long).toContain('data-truncated="true"');
    expect(long).toContain('tabindex="0"');
    expect(long).toContain("Reality_Config_Demo_____…");
    expect(long).toContain(longText);
    expect(long).toContain("ui-visually-hidden");
    expect(long).not.toContain('role="tooltip"');
  });

  it("ships ellipsis, focus-visible and custom fixed portal tooltip styles", () => {
    const css = readFileSync(new URL("./ui.css", import.meta.url), "utf8");
    expect(css).toContain(".truncated-text { position: relative;");
    expect(css).toContain("text-overflow: ellipsis");
    expect(css).toContain(".truncated-text:focus-visible");
    expect(css).toContain(".custom-tooltip { position: fixed;");
    expect(css).toContain("max-inline-size: min(420px, calc(100vw - 16px))");
    expect(css).toContain("pointer-events: auto");
    expect(css).toContain(".custom-tooltip--closing");
    expect(TOOLTIP_GRACE_MS).toBe(1000);
    expect(TOOLTIP_FADE_MS).toBe(160);
    expect(TOOLTIP_SHOW_DELAY_MS).toBe(350);
  });

  it("truncates long panel titles while preserving their full accessible text", () => {
    const title = "Selected: Reality_Config_Demo_____100_GB__Gaming_Work_Don_t_Use_For_Download";
    const html = renderToStaticMarkup(<TruncatedText text={title} maxChars={32} />);
    expect(html).toContain("Selected: Reality_Config_Demo___…");
    expect(html).toContain(title);
  });
});
