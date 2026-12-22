import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  UI_MODE_STORAGE_KEY,
  UiModeProvider,
  parseUiMode,
  readUiMode,
  useUiMode,
  writeUiMode,
  type UiModeStorage,
} from "./uiMode";

const memoryStorage = (initial?: string): UiModeStorage & { data: Map<string, string> } => {
  const data = new Map<string, string>();
  if (initial !== undefined) data.set(UI_MODE_STORAGE_KEY, initial);
  return {
    data,
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value);
    },
  };
};

const Probe = () => {
  const { mode, isBasic, isAdvanced } = useUiMode();
  return <span>{mode}|{String(isBasic)}|{String(isAdvanced)}</span>;
};

describe("desktop UI mode preference", () => {
  it("parses, reads and writes basic/advanced mode with basic default", () => {
    expect(parseUiMode(null)).toBe("basic");
    expect(parseUiMode("basic")).toBe("basic");
    expect(parseUiMode("advanced")).toBe("advanced");
    expect(parseUiMode("other")).toBe("basic");
    const storage = memoryStorage();
    expect(readUiMode(storage)).toBe("basic");
    writeUiMode("advanced", storage);
    expect(readUiMode(storage)).toBe("advanced");
    expect(storage.data.get(UI_MODE_STORAGE_KEY)).toBe("advanced");
    writeUiMode("basic", storage);
    expect(readUiMode(storage)).toBe("basic");
  });

  it("provides mode context to screens with an SSR-safe default", () => {
    expect(renderToStaticMarkup(<Probe />)).toContain("basic|true|false");
    expect(
      renderToStaticMarkup(
        <UiModeProvider initialMode="advanced">
          <Probe />
        </UiModeProvider>,
      ),
    ).toContain("advanced|false|true");
  });
});
