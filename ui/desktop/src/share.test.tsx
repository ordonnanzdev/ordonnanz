import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { parseDeepLink } from "./deepLinks";
import { DeepLinkConfirmation, QrCode, SharePanel } from "./share";

describe("deep links and QR sharing", () => {
  it("parses allowlisted deep-link actions and rejects unsafe ones", () => {
    expect(parseDeepLink("ordonnanz://show/settings")).toEqual({ action: "show", screen: "settings" });
    for (const screen of ["network-testing", "testing", "route-tester"]) {
      expect(parseDeepLink(`ordonnanz://show/${screen}`)).toEqual({ action: "show", screen });
    }
    expect(parseDeepLink("ordonnanz://route?target=example.com&network=udp&port=8443")).toEqual({
      action: "route_test",
      target: "example.com",
      network: "udp",
      port: 8443,
    });
    expect(parseDeepLink("ordonnanz://import?link=vless%3A%2F%2F00112233-4455-6677-8899-aabbccddeeff%40example.net%3A443")).toEqual({
      action: "import",
      link: "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443",
      requires_confirmation: true,
    });
    expect(parseDeepLink("https://example.com")).toBeNull();
    expect(parseDeepLink("ordonnanz://show/unknown")).toBeNull();
    expect(parseDeepLink("ordonnanz://import?link=https%3A%2F%2Fexample.com")).toBeNull();
    expect(parseDeepLink("ordonnanz://connect?profile=../escape")).toBeNull();
    expect(parseDeepLink("ordonnanz://route?target=example.com&port=0")).toBeNull();
  });

  it("renders a scannable inline SVG QR code and share panel with credential warning", () => {
    const qr = renderToStaticMarkup(
      <QrCode value="vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443#work" label="Profile QR" />,
    );
    expect(qr).toContain('role="img"');
    expect(qr).toContain('aria-label="Profile QR"');
    expect(qr).toContain("<path");
    expect(qr).not.toContain("<img");
    const panel = renderToStaticMarkup(
      <SharePanel link="vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443#work" />,
    );
    expect(panel).toContain("Profile share QR code");
    expect(panel).toContain("Copy link");
    expect(panel).toContain("never logged");
    expect(panel).toContain('type="password"');
    expect(panel).toContain('aria-label="Show Share link"');
  });

  it("requires explicit confirmation before deep-link import or connect", () => {
    const action = parseDeepLink("ordonnanz://import?link=vless%3A%2F%2F00112233-4455-6677-8899-aabbccddeeff%40example.net%3A443");
    const html = renderToStaticMarkup(
      <DeepLinkConfirmation action={action} onConfirm={() => undefined} onCancel={() => undefined} />,
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain("Confirm import from link");
    expect(html).toContain('disabled=""');
    expect(html).toContain("without activating it");
  });
});
