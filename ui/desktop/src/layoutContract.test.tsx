import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DesktopLayoutProvider } from "./desktopLayout";
import { AppShell } from "./components/AppShell";
import { Button, Dialog, DialogActions, Panel, Toolbar } from "./components/ui";

const sourceRoot = fileURLToPath(new URL(".", import.meta.url));

const readCss = (relativePath: string) =>
  readFileSync(join(sourceRoot, relativePath), "utf8");

const cssFiles = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    return entry.isDirectory() ? cssFiles(path) : entry.name.endsWith(".css") ? [path] : [];
  });

describe("responsive layout and alignment contract", () => {
  it("uses logical, direction-aware horizontal CSS everywhere in the desktop UI", () => {
    const offenders: string[] = [];
    const physicalHorizontal = /(?:^|[;{]\s*)(?:(?:margin|padding|border)-(?:left|right)|left|right)\s*:|text-align\s*:\s*(?:left|right)\b|float\s*:\s*(?:left|right)\b/;
    for (const file of cssFiles(sourceRoot)) {
      const lines = readFileSync(file, "utf8").split("\n");
      lines.forEach((line, index) => {
        if (physicalHorizontal.test(line)) {
          offenders.push(`${relative(sourceRoot, file)}:${index + 1}: ${line.trim()}`);
        }
      });
    }
    expect(offenders).toEqual([]);
  });

  it("keeps page title and status leading and header controls trailing in a responsive grid", () => {
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider initialLayout="detailed">
        <AppShell
          active="profiles"
          onNavigate={() => undefined}
          statusSlot={<span>Ready</span>}
          actions={<Button>Notify</Button>}
        >
          <p>Body</p>
        </AppShell>
      </DesktopLayoutProvider>,
    );
    const titleBlock = html.indexOf("app-shell__title-block");
    const status = html.indexOf("app-shell__status");
    const headerSide = html.indexOf("app-shell__header-side");
    const actions = html.indexOf("app-shell__actions");
    expect(html).toContain("app-shell__title-main");
    expect(titleBlock).toBeGreaterThan(-1);
    expect(status).toBeGreaterThan(titleBlock);
    expect(headerSide).toBeGreaterThan(status);
    expect(actions).toBeGreaterThan(headerSide);

    const shellCss = readCss("components/shell.css");
    expect(shellCss).toContain("grid-template-columns: minmax(0, 1fr) auto");
    expect(shellCss).toContain(".app-shell__title-main");
    expect(shellCss).toContain(".app-shell__title-row { display: flex");
    expect(shellCss).toMatch(/@media \(max-width: 720px\) \{[\s\S]*?\.app-shell__header \{ grid-template-columns: minmax\(0, 1fr\)/);
    expect(shellCss).toContain(".app-shell__title-row { grid-column: 1;");
    expect(shellCss).toContain(".app-shell__header-side { grid-column: 1; width: 100%; justify-content: flex-end;");

    const rtlCss = readCss("components/rtl.css");
    expect(rtlCss).not.toMatch(/\[dir="rtl"\][^{]*(?:app-shell__actions|ui-dialog__footer)/);
  });

  it("keeps decorative colored side stripes out of cards, callouts and status rows", () => {
    const offenders: string[] = [];
    for (const file of cssFiles(sourceRoot)) {
      const lines = readFileSync(file, "utf8").split("\n");
      lines.forEach((line, index) => {
        const location = `${relative(sourceRoot, file)}:${index + 1}: ${line.trim()}`;
        for (const part of line.split(";")) {
          const trimmed = part.trim();
          if (!trimmed) continue;
          const declaration = trimmed.includes("{")
            ? trimmed.slice(trimmed.indexOf("{") + 1).trim()
            : trimmed;
          if (!declaration) continue;
          const border = declaration.match(/^border-(?:inline-start|inline-end|left|right)\s*:\s*([0-9.]+)px\s+solid\s+(.+)$/);
          if (border) {
            const width = Number(border[1]);
            const color = border[2].trim();
            const chevron = /::after|currentColor/.test(line) && width <= 2;
            if (width > 1 && !chevron) offenders.push(location);
            if (width === 1 && /accent|primary|warning|danger|success|link/.test(color)) offenders.push(location);
          }
          if (/^box-shadow\s*:\s*inset\s+-?[1-9]\d*px\s+0\b/.test(declaration)) offenders.push(location);
        }
      });
    }
    expect(offenders).toEqual([]);
  });

  it("keeps shared callouts, Optimizer cards, empty states and unread rows free of side stripes", () => {
    expect(readCss("components/discovery.css")).not.toContain("border-inline-start");
    expect(readCss("components/notifications.css")).not.toContain("box-shadow: inset 3px");
    expect(readCss("components/notifications.css")).not.toContain("[dir=\"rtl\"] .notice-item--unread");
    expect(readCss("screens/gaming.css")).not.toContain("border-inline-start: 3px");
    expect(readCss("components/compact.css")).not.toMatch(/\.ui-empty\s*\{[^}]*border-inline-start/);
    expect(readCss("components/ui.css")).toContain(".ui-error-banner { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: var(--space-3); border: 1px solid var(--danger);");
  });

  it("renders shared toolbar context leading and action order trailing", () => {
    const html = renderToStaticMarkup(
      <Toolbar
        label="Profiles actions"
        actions={<><Button>Details</Button><Button variant="primary">Import profile</Button></>}
      >
        <p>Status text</p>
      </Toolbar>,
    );
    expect(html).toContain('class="ui-toolbar"');
    expect(html).toContain('role="group"');
    expect(html).toContain('aria-label="Profiles actions"');
    expect(html.indexOf('class="ui-toolbar__leading"')).toBeLessThan(html.indexOf('class="ui-toolbar__actions ui-actions-end"'));
    expect(html).toContain("<p>Status text</p>");
    expect(html.indexOf("Details")).toBeLessThan(html.indexOf("Import profile"));
    const css = readCss("components/ui.css");
    expect(css).toContain(".ui-toolbar__actions { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end;");
    expect(css).toContain("margin-inline-start: auto");
  });

  it("aligns panel headings leading, panel actions trailing and table semantics by role", () => {
    const html = renderToStaticMarkup(
      <div>
        <Panel title="Long panel title" description="Description" actions={<Button>Action</Button>}>
          <table className="ui-table">
            <thead>
              <tr>
                <th className="ui-cell-select">Select</th>
                <th>Name</th>
                <th data-align="end">Traffic</th>
                <th className="ui-cell-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr aria-selected="true">
                <td className="ui-cell-select">Selected</td>
                <td>Profile</td>
                <td data-align="end">1.2 MB</td>
                <td className="ui-cell-actions"><Button>Open</Button></td>
              </tr>
            </tbody>
          </table>
        </Panel>
      </div>,
    );
    expect(html.indexOf("ui-panel__title")).toBeLessThan(html.indexOf("ui-panel__actions"));
    expect(html).toContain('data-align="end">Traffic');
    expect(html).toContain('class="ui-cell-actions">Actions');
    expect(html).toContain('aria-selected="true"');
    const css = readCss("components/ui.css");
    expect(css).toContain(".ui-panel__actions { margin-inline-start: auto; text-align: end; }");
    expect(css).toContain('.ui-table :is(th, td)[data-align="end"] { text-align: end; font-variant-numeric: tabular-nums; }');
    expect(css).toContain(".ui-table :is(th, td).ui-cell-actions { text-align: end; white-space: nowrap; }");
    expect(css).toContain(".ui-table tr[aria-selected=\"true\"] > :is(th, td) { background: var(--selected); }");
  });

  it("keeps dialog title leading, close trailing and stacks actions on phones", () => {
    const html = renderToStaticMarkup(
      <Dialog
        open
        title="A long dialog title that must wrap without pushing the close control away"
        guidance="Helpful context"
        footer={<DialogActions dismiss={<Button>Cancel</Button>} actions={<><Button>Secondary</Button><Button variant="primary">Save</Button></>} />}
        onClose={() => undefined}
      >
        <p>Body</p>
      </Dialog>,
    );
    const heading = html.indexOf("ui-dialog__heading");
    const close = html.indexOf('aria-label="Close dialog"');
    const body = html.indexOf("ui-dialog__body");
    expect(heading).toBeGreaterThan(-1);
    expect(close).toBeGreaterThan(heading);
    expect(body).toBeGreaterThan(close);
    expect(html.indexOf("ui-dialog-actions__dismiss")).toBeLessThan(html.indexOf("ui-dialog-actions__primary"));
    const css = readCss("components/ui.css");
    expect(css).toContain(".ui-dialog__header { flex: 0 0 auto; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;");
    expect(css).toMatch(/@media \(max-width: 640px\) \{[\s\S]*?\.ui-dialog-actions__primary \{ margin-inline-start: 0; inline-size: 100%; justify-content: flex-start; flex-direction: column;/);
    expect(css).toMatch(/@media \(max-width: 480px\) \{[\s\S]*?\.ui-dialog-actions__dismiss > \.ui-button \{ inline-size: 100%; \}/);
  });
});
