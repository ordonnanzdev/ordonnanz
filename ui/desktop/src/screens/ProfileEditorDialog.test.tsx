import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { UiModeProvider } from "../uiMode";
import type { CheckResponse } from "../daemonApi";
import {
  ProfileEditorDialog,
  diagnosticSummary,
  isUnsaved,
} from "./ProfileEditorDialog";

const invalid: CheckResponse = {
  valid: false,
  diagnostics: [
    { code: "ORD1001", severity: "error", pointer: "/outbounds/0", message: "unknown outbound" },
    { code: "ORD2001", severity: "warning", pointer: "/extra", message: "unknown key" },
  ],
};

const vlessSource = JSON.stringify(
  {
    config_version: 1,
    outbounds: [
      {
        type: "vless",
        tag: "proxy",
        server: "edge.example.com",
        server_port: 443,
        uuid: "00112233-4455-6677-8899-aabbccddeeff",
        tls: {
          server_name: "dl.google.com",
          fingerprint: "chrome",
          reality: {
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            short_id: "c5e6c93c",
            spider_x: "/",
            pqv: "synthetic-pq",
          },
        },
        transport: { type: "xhttp", path: "/", mode: "auto", x_padding_bytes: "100-1000" },
      },
    ],
    route: { rules: [], final: "proxy" },
    log: { level: "info" },
  },
  null,
  2,
);

const trojanSource = JSON.stringify(
  {
    config_version: 1,
    outbounds: [
      { type: "trojan", tag: "proxy", server: "edge.example.com", server_port: 443, password: "secret" },
    ],
    route: { rules: [], final: "proxy" },
  },
  null,
  2,
);

const render = (
  props: Partial<Parameters<typeof ProfileEditorDialog>[0]> = {},
  mode: "basic" | "advanced" = "basic",
) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>
        <UiModeProvider initialMode={mode}>
          <ProfileEditorDialog
            open
            name="work"
            onClose={() => {}}
            initialSource={vlessSource}
            {...props}
          />
        </UiModeProvider>
      </I18nProvider>
    </ThemeProvider>,
  );

describe("profile editor dialog and import/export UX", () => {
  it("shows each configured outbound and keeps the selected final group in Normal mode", () => {
    const config = JSON.parse(vlessSource);
    config.outbounds.push({ ...config.outbounds[0], tag: "second-exit" });
    config.route.final_balancer = "pool";
    delete config.route.final;
    config.route.balancers = [{ tag: "pool", members: [config.outbounds[0].tag, "second-exit"], strategy: "round_robin" }];
    const html = render({ initialSource: JSON.stringify(config) });
    expect(html).toContain("Editing outbound");
    expect(html).toContain("second-exit");
    expect(html).toContain("Build a group from saved profiles");
    expect(html).toContain('value="pool" selected=""');
    expect(html).toContain("pool (group)");
    expect(html).toContain("Final route");
  });
  it("tracks dirty state and summarizes diagnostics", () => {
    expect(isUnsaved("a", "b")).toBe(true);
    expect(isUnsaved("a", "a")).toBe(false);
    expect(diagnosticSummary([])).toBe("No diagnostics.");
    expect(diagnosticSummary(invalid.diagnostics)).toBe("1 error(s), 1 warning(s)");
  });

  it("renders the normal form with fields, descriptions and selectable options", () => {
    const html = render({
      initialValidation: invalid,
      initialLink: "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443#work",
    });
    expect(html).toContain("Edit profile: work");
    expect(html).toContain("Normal");
    expect(html).toContain("Advanced JSON");
    expect(html).toContain('role="tablist" aria-label="Editor mode" aria-orientation="horizontal"');
    expect(html).toContain('aria-selected="true"');
    expect(html).not.toContain("JSONC configuration (.ordn)");
    expect(html).toContain("Protocol type");
    expect(html).toContain("UUID");
    expect(html).toContain("VLESS user ID from your provider");
    expect(html).toContain('aria-label="Show UUID"');
    expect(html).toContain('aria-pressed="false"');
    expect(html).toContain('<option value="reality" selected="">REALITY</option>');
    expect(html).toContain('<option value="xhttp" selected="">XHTTP</option>');
    expect(html).toContain('<option value="stream-one">stream-one</option>');
    expect(html).toContain("REALITY public key");
    expect(html).toContain("Padding range");
    expect(html).toContain("Default outbound");
    expect(html).toContain("Log level");
    expect(html).toContain("1 error(s), 1 warning(s)");
    expect(html).toContain("ORD1001");
    expect(html).toContain("/outbounds/0");
    expect(html).toContain("unknown outbound");
    expect(html).toContain("Profile share QR code");
    expect(html).toContain("Share link for work");
    expect(html).toContain("Check");
    expect(html).toContain("Format");
    expect(html).toContain("Import share link");
    const footerIndex = html.indexOf('class="ui-dialog__footer"');
    expect(footerIndex).toBeGreaterThan(html.indexOf('id="profile-editor-panel"'));
    const footer = html.slice(footerIndex);
    expect(footer).toContain("Close");
    expect(footer).toContain("Save");
    expect(footer).toContain("Format");
    expect(footer).toContain("Check");
    expect(footer).toContain("Export profile link");
    expect(footer).toContain("Import share link");
  });

  it("shows only fields that belong to the selected protocol", () => {
    const html = render({ initialSource: trojanSource });
    expect(html).toContain("Trojan password from your provider");
    expect(html).toContain('aria-label="Show Password"');
    expect(html).not.toContain("VLESS user ID from your provider");
    expect(html).not.toContain("REALITY public key");
    expect(html).toContain('<option value="trojan" selected="">Trojan</option>');
  });

  it("uses the JSONC editor in advanced mode and when JSON cannot be parsed", () => {
    const advanced = render(
      { initialSource: '{\n  // comment\n  "config_version": 1\n}', initialValidation: invalid },
      "advanced",
    );
    expect(advanced).toContain("JSONC configuration (.ordn)");
    expect(advanced).toContain("4 line(s) · JSONC");
    expect(advanced).toContain("Show JSONC secrets");
    expect(advanced).toContain("Raw JSONC is masked by default");
    expect(advanced).not.toContain("// comment");
    expect(advanced).not.toContain("Protocol type");

    const malformed = render({ initialSource: "{ // broken" }, "basic");
    expect(malformed).toContain("JSONC configuration (.ordn)");
    expect(malformed).toContain("Profile JSON could not be parsed");
    expect(malformed).not.toContain("Protocol type");
  });

  it("renders nothing when closed", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <ProfileEditorDialog open={false} name="work" onClose={() => {}} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).not.toContain("role=\"dialog\"");
    expect(html).not.toContain("Edit profile: work");
  });
});
