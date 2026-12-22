import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { RoutingOutboundDialog } from "./RoutingOutboundDialog";

const existingConfig = {
  config_version: 1,
  outbounds: [
    {
      type: "vless",
      tag: "proxy",
      server: "edge.example.com",
      server_port: 443,
      uuid: "00112233-4455-6677-8899-aabbccddeeff",
    },
  ],
  route: {
    rules: [{ domain_suffix: [".ir"], outbound: "proxy" }],
    final: "proxy",
  },
};

const renderDialog = (props: {
  open?: boolean;
  config?: Record<string, unknown>;
  index?: number | null;
}) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>
        <RoutingOutboundDialog
          open={props.open ?? true}
          config={props.config ?? existingConfig}
          index={props.index === undefined ? null : props.index}
          onClose={() => undefined}
          onSave={() => undefined}
        />
      </I18nProvider>
    </ThemeProvider>,
  );

describe("routing outbound dialog", () => {
  it("renders a structured add-outbound modal with destination, routing and live test sections", () => {
    const html = renderDialog({ config: { config_version: 1, outbounds: [], route: { final: "direct" } } });
    expect(html).toContain('role="dialog"');
    expect(html).toContain("routing-outbound-dialog");
    expect(html).toContain("Add outbound");
    expect(html).toContain("Where it connects");
    expect(html).toContain("Protocol type");
    expect(html).toContain("Outbound tag");
    expect(html).toContain("Server address");
    expect(html).toContain("Port");
    expect(html).toContain("UUID");
    expect(html).toContain("Security and transport");
    expect(html).toContain("Transport security");
    expect(html).toContain("Transport");
    expect(html).toContain("Routing");
    expect(html).toContain("Use as final fallback for unmatched traffic");
    expect(html).toContain("Current final fallback: direct");
    expect(html).toContain("Add a routing rule for this outbound");
    expect(html).toContain("Live test");
    expect(html).toContain("Test server");
    expect(html).toContain("Validate draft");
    expect(html).toContain("Server TCP only proves the daemon can open a TCP connection");
    expect(html).toContain('value="proxy"');
    expect(html).toContain("Chain through another outbound (optional)");
    expect(html).toContain("Nothing is applied yet");
  });

  it("prefills edit mode with the selected outbound and shows its current usage", () => {
    const html = renderDialog({ config: existingConfig, index: 0 });
    expect(html).toContain("Edit outbound: proxy");
    expect(html).toContain('value="proxy"');
    expect(html).toContain('value="edge.example.com"');
    expect(html).toContain('value="443"');
    expect(html).toContain("Currently selected by final fallback and rule #1.");
    expect(html).toContain("Save outbound");
  });

  it("renders nothing when closed", () => {
    const html = renderDialog({ open: false, config: existingConfig });
    expect(html).not.toContain('role="dialog"');
    expect(html).not.toContain("Add outbound");
  });
});
