import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  JsoncEditor,
  diagnosticCounts,
  insertIndent,
  lineCount,
  maskJsoncSecrets,
} from "./JsoncEditor";

describe("JSONC .ordn editor", () => {
  it("counts lines, inserts indentation and summarizes diagnostics", () => {
    expect(lineCount("a\nb\nc")).toBe(3);
    expect(lineCount("")).toBe(1);
    const inserted = insertIndent('{\n"a": 1\n}', 2, 2);
    expect(inserted.value).toBe('{\n  "a": 1\n}');
    expect(inserted.selectionStart).toBe(4);
    const selected = insertIndent("abcdef", 1, 3, "XX");
    expect(selected.value).toBe("aXXdef");
    expect(selected.selectionStart).toBe(3);
    expect(
      diagnosticCounts([
        { code: "ORD1001", severity: "error", pointer: "/", message: "x" },
        { code: "ORD2001", severity: "warning", pointer: "/a", message: "y" },
        { code: "ORD2002", severity: "error", pointer: "/b", message: "z" },
      ]),
    ).toEqual({ errors: 2, warnings: 1 });
  });

  it("renders line numbers, a labeled textarea, format/check actions and diagnostics", () => {
    const html = renderToStaticMarkup(
      <JsoncEditor
        label="Profile JSONC"
        value={'{\n  // keep me\n  "config_version": 1\n}'}
        onChange={() => undefined}
        invalid
        footer="Comments survive formatting."
        onFormat={() => undefined}
        onCheck={() => undefined}
        diagnostics={[
          { code: "ORD1001", severity: "error", pointer: "/", message: "syntax error" },
        ]}
      />,
    );
    expect(html).toContain("Profile JSONC");
    expect(html).toContain('aria-label="Profile JSONC"');
    expect(html).toContain('aria-invalid="true"');
    expect(html).toContain('aria-describedby="jsonc-editor-footer"');
    expect(html).toContain("4 line(s)");
    expect(html).toContain("Format JSONC");
    expect(html).toContain("Check");
    expect(html).toContain("ORD1001");
    expect(html).toContain("syntax error");
    expect(html).toContain("Comments survive formatting.");
    expect(html).toMatch(/<ol class="jsonc-editor__gutter"[^>]*><li>1<\/li><li>2<\/li><li>3<\/li><li>4<\/li><\/ol>/);
  });

  it("masks raw JSONC secrets by default with an explicit reveal control", () => {
    expect(maskJsoncSecrets("{\n  \"password\": \"super-secret\"\n}")).toBe(
      "•\n  ••••••••••• ••••••••••••••\n•",
    );
    const html = renderToStaticMarkup(
      <JsoncEditor
        label="Profile JSONC"
        value={'{"password":"super-secret"}'}
        onChange={() => undefined}
        secret
      />,
    );
    expect(html).toContain("Show JSONC secrets");
    expect(html).toContain('aria-pressed="false"');
    expect(html).not.toContain("super-secret");
    expect(html).toContain("Raw JSONC is masked by default");
  });
});
