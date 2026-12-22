import { useEffect, useRef, useState } from "react";
import type { DesktopPlatform } from "../platform";
import { formatShortcut, shortcutChordFromEvent } from "../shortcuts";

export interface ShortcutRecorderProps {
  actionId: string;
  actionLabel: string;
  binding: string;
  platform?: DesktopPlatform;
  recording: boolean;
  onRecordingChange: (recording: boolean) => void;
  onChange: (binding: string) => void;
}

/** Key-capture button: click to record a new chord, Escape cancels, Backspace clears. */
export const ShortcutRecorder = ({
  actionId,
  actionLabel,
  binding,
  platform,
  recording,
  onRecordingChange,
  onChange,
}: ShortcutRecorderProps) => {
  const onChangeRef = useRef(onChange);
  const onRecordingChangeRef = useRef(onRecordingChange);
  onChangeRef.current = onChange;
  onRecordingChangeRef.current = onRecordingChange;
  const [hint, setHint] = useState<string | null>(null);

  useEffect(() => {
    if (!recording) {
      setHint(null);
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      event.preventDefault();
      event.stopPropagation();
      if (event.key === "Escape") {
        onRecordingChangeRef.current(false);
        return;
      }
      if (event.key === "Backspace" || event.key === "Delete") {
        onChangeRef.current("");
        onRecordingChangeRef.current(false);
        return;
      }
      const chord = shortcutChordFromEvent(event);
      if (chord) {
        onChangeRef.current(chord);
        onRecordingChangeRef.current(false);
      } else {
        setHint(
          "That key is not supported. Try a letter, digit, function key, or a named key such as Tab or Enter.",
        );
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [recording]);

  return (
    <div className="shortcut-recorder">
      <button
        type="button"
        className="shortcut-recorder__button"
        data-shortcut-capture={actionId}
        aria-label={`Change shortcut for ${actionLabel}`}
        aria-pressed={recording}
        onClick={() => {
          setHint(null);
          onRecordingChange(!recording);
        }}
      >
        {recording ? "Press keys…" : formatShortcut(binding, platform)}
      </button>
      {recording && (
        <span className="shortcut-recorder__hint" role="status">
          {hint ?? "Press the new key combination. Escape cancels; Backspace clears the shortcut."}
        </span>
      )}
    </div>
  );
};
