import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SecretTextArea } from "./SecretInput";

describe("masked secret textarea", () => {
  it("masks values by default and exposes a per-field reveal control", () => {
    const html = renderToStaticMarkup(
      <SecretTextArea
        id="custom-params"
        label="Custom provider parameters"
        value={'{"token":"top-secret-value"}'}
        onChange={() => undefined}
        describedBy="custom-params-hint"
      />,
    );
    expect(html).toContain('readOnly=""');
    expect(html).not.toContain("top-secret-value");
    expect(html).toContain('aria-label="Show Custom provider parameters"');
    expect(html).toContain('aria-pressed="false"');
  });
});
