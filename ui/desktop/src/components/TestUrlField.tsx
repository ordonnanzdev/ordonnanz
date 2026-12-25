import { SelectField, TextField } from "./ui";
import { useDesktopLayout } from "../desktopLayout";
import { TEST_URL_CUSTOM, TEST_URL_PRESETS, testUrlPresetById, testUrlPresetId } from "../testUrls";
import type { ReactNode } from "react";

export interface TestUrlFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: ReactNode;
  essentialHint?: boolean;
  placeholder?: string;
  presetLabel?: string;
  className?: string;
  /** Page-shortcut target key for the URL field. */
  shortcut?: string;
  /** Page-shortcut target key for the URL preset selector. */
  presetShortcut?: string;
}

/** Test URL text input paired with a selectable list of common connectivity-test URLs. */
export const TestUrlField = ({
  label,
  value,
  onChange,
  hint,
  essentialHint,
  placeholder,
  presetLabel = "Preset test URL",
  className,
  shortcut,
  presetShortcut,
}: TestUrlFieldProps) => {
  const { layout } = useDesktopLayout();
  return (
    <div className={className ? `test-url-field ${className}` : "test-url-field"}>
      <SelectField
        label={presetLabel}
        shortcut={presetShortcut}
        value={testUrlPresetId(value)}
        onChange={(event) => {
          const preset = testUrlPresetById(event.target.value);
          if (preset) onChange(preset.url);
        }}
      >
        <option value={TEST_URL_CUSTOM}>Custom URL</option>
        {TEST_URL_PRESETS.map((preset) => (
          <option key={preset.id} value={preset.id}>
            {preset.label}{layout === "detailed" ? ` — ${preset.url}` : ""}
          </option>
        ))}
      </SelectField>
      <TextField
        label={label}
        shortcut={shortcut}
        ltr
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        hint={hint}
        essentialHint={essentialHint}
      />
    </div>
  );
};
