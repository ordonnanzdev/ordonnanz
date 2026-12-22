import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { QuitTipDialog } from "./QuitTip";

const render = (details: Parameters<typeof QuitTipDialog>[0]["details"]) =>
  renderToStaticMarkup(<QuitTipDialog details={details} busy={false} error="" remember={false}
    setRemember={vi.fn()} onCancel={vi.fn()} onQuit={vi.fn()} />);

describe("quit guidance", () => {
  it("offers to keep the active connection running and explains missing terminal tools", () => {
    const html = render({ backgroundEnabled: false, terminal: { installed: false, path_configured: false } });
    expect(html).toContain("Enable background core and quit");
    expect(html).toContain("missing from the managed install folder");
    expect(html).toContain("Install &amp; PATH");
    expect(html).toContain("Don’t show again");
  });

  it("offers PATH setup for an installed core without asking to enable the background core again", () => {
    const html = render({ backgroundEnabled: true, terminal: { installed: true, path_configured: false } });
    expect(html).toContain("need to be added to your shell’s PATH");
    expect(html).not.toContain("missing from the managed install folder");
    expect(html).not.toContain("Enable background core and quit");
  });
});
