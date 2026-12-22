import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import type { ImportFromClientResponse, ImportSourcesResponse } from "../daemonApi";
import { ClientImportPanel, clientImportSummary, sourceImportStatus } from "./ClientImportPanel";

const sources: ImportSourcesResponse = {
  sources: [
    {
      id: "throne",
      name: "Throne",
      path: "/Users/fixture/Library/Preferences/Throne/config/throne.db",
      delete_source_supported: false,
      delete_source_note:
        "Throne keeps profiles inside its shared throne.db database, so its data file is kept after import. Imported profiles are copied into ordonnanz and stay in Throne unless you remove them there.",
      profiles: [
        { id: "1", name: "Work", kind: "vless", importable: true, detail: "maps to an ordonnanz profile" },
        { id: "2", name: "WG", kind: "wireguard", importable: false, detail: "profile type `wireguard` is not mapped to an importable format" },
      ],
    },
    {
      id: "nekoray",
      name: "NekoRay / NekoBox",
      path: "/Users/fixture/Library/Application Support/nekoray/profiles",
      delete_source_supported: true,
      delete_source_note: "Each NekoRay profile is one JSON file.",
      profiles: [
        { id: "1", name: "Persian Node", kind: "vless", importable: true, detail: "maps to an ordonnanz profile" },
      ],
    },
  ],
  notes: ["Throne data at /tmp/missing was not readable"],
};

const render = (panel: ReactNode) =>
  renderToStaticMarkup(
    <ThemeProvider>
      <I18nProvider>{panel}</I18nProvider>
    </ThemeProvider>,
  );

describe("client import panel", () => {
  it("describes import counts and whether any profile was imported", () => {
    const response: ImportFromClientResponse = {
      source_id: "nekoray",
      profiles: [
        { source_profile_id: "1", source_name: "Persian Node", status: "imported", profile_name: "Persian_Node", detail: "imported" },
        { source_profile_id: "2", source_name: "Chain", status: "skipped", detail: "not mapped" },
        { source_profile_id: "3", source_name: "Broken", status: "failed", detail: "invalid" },
      ],
      deleted_files: ["/Users/fixture/Library/Application Support/nekoray/profiles/1.json"],
      notes: ["Throne keeps profiles inside one shared database file"],
    };
    expect(clientImportSummary(response)).toBe(
      "Imported 1 profile(s), skipped 1, failed 1; deleted 1 source file(s).",
    );
    expect(sourceImportStatus(response)).toBe("pass");
    expect(
      sourceImportStatus({ ...response, profiles: response.profiles.slice(1) }),
    ).toBe("fail");
  });

  it("lists detected sources, skipped reasons and the delete-source choice only where supported", () => {
    const html = render(<ClientImportPanel initialSources={sources} />);
    expect(html).toContain("Import from other VPN apps");
    expect(html).toContain("Throne");
    expect(html).toContain("throne.db");
    expect(html).toContain("Work");
    expect(html).toContain("Can import");
    expect(html).toContain("Skipped");
    expect(html).toContain("profile type `wireguard` is not mapped");
    expect(html).toContain("Import 1 profile(s)");
    expect(html).toContain("NekoRay / NekoBox");
    expect(html).toContain("Delete NekoRay / NekoBox profile files after a successful import");
    expect(html).toContain("Off (default): imported files stay in NekoRay / NekoBox.");
    expect(html).toContain("Throne keeps profiles inside its shared throne.db database");
    expect(html).not.toContain("Delete Throne profile files");
    expect(html).toContain("Beginner tip");
    expect(html).toContain("partial reads are reported honestly");
  });

  it("shows the empty state and notes when no source is detected", () => {
    const html = render(
      <ClientImportPanel
        initialSources={{ sources: [], notes: ["NekoRay profiles folder not found"] }}
      />,
    );
    expect(html).toContain("No importable VPN app data found");
    expect(html).toContain("Open a supported app once");
    expect(html).toContain("NekoRay profiles folder not found");
  });

  it("renders an import result summary with per-profile status and deleted files", () => {
    const html = render(
      <ClientImportPanel
        initialSources={sources}
        initialResult={{
          source_id: "nekoray",
          profiles: [
            { source_profile_id: "1", source_name: "Persian Node", status: "imported", profile_name: "Persian_Node", detail: "imported" },
          ],
          deleted_files: ["/Users/fixture/Library/Application Support/nekoray/profiles/1.json"],
          notes: [],
        }}
      />,
    );
    expect(html).toContain("Imported 1 profile(s), skipped 0, failed 0; deleted 1 source file(s).");
    expect(html).toContain("Persian Node → Persian_Node");
    expect(html).toContain("Deleted source files:");
  });
});
