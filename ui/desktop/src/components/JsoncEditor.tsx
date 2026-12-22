import { useMemo, useRef, type KeyboardEvent } from "react";
import type { DiagnosticView } from "../daemonApi";
import { TruncatedText } from "./TruncatedText";
import { Badge, Button } from "./ui";

export const lineCount = (text: string): number => text.split("\n").length;

export interface IndentResult {
  value: string;
  selectionStart: number;
  selectionEnd: number;
}

/** Insert spaces at the current selection, preserving surrounding JSONC text and comments. */
export const insertIndent = (
  value: string,
  selectionStart: number,
  selectionEnd: number,
  indent = "  ",
): IndentResult => {
  const next = value.slice(0, selectionStart) + indent + value.slice(selectionEnd);
  return {
    value: next,
    selectionStart: selectionStart + indent.length,
    selectionEnd: selectionStart + indent.length,
  };
};

export const diagnosticCounts = (diagnostics: DiagnosticView[]) => ({
  errors: diagnostics.filter((diagnostic) => diagnostic.severity === "error").length,
  warnings: diagnostics.filter((diagnostic) => diagnostic.severity === "warning").length,
});

export interface JsoncEditorProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  diagnostics?: DiagnosticView[];
  rows?: number;
  invalid?: boolean;
  footer?: string;
  onFormat?: () => void;
  onCheck?: () => void;
  busy?: boolean;
  readOnly?: boolean;
}

export const JsoncEditor = ({
  label,
  value,
  onChange,
  diagnostics = [],
  rows = 20,
  invalid = false,
  footer,
  onFormat,
  onCheck,
  busy = false,
  readOnly = false,
}: JsoncEditorProps) => {
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const lines = useMemo(() => Array.from({ length: lineCount(value) }, (_, index) => index + 1), [value]);
  const counts = diagnosticCounts(diagnostics);
  const onKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key !== "Tab" || readOnly) return;
    event.preventDefault();
    const target = event.currentTarget;
    const result = insertIndent(value, target.selectionStart, target.selectionEnd);
    onChange(result.value);
    queueMicrotask(() => {
      textareaRef.current?.setSelectionRange(result.selectionStart, result.selectionEnd);
    });
  };
  return (
    <div className="jsonc-editor">
      <div className="jsonc-editor__header">
        <span className="ui-field__label">
          <TruncatedText text={label} maxChars={64} />
        </span>
        <div className="jsonc-editor__meta">
          <span className="ui-field__hint" dir="ltr">
            {lines.length} line(s) · JSONC
          </span>
          {diagnostics.length > 0 && (
            <span className="jsonc-editor__counts" role="status">
              {counts.errors} error(s), {counts.warnings} warning(s)
            </span>
          )}
          {onFormat && (
            <Button size="sm" disabled={busy || readOnly} onClick={onFormat}>
              Format JSONC
            </Button>
          )}
          {onCheck && (
            <Button size="sm" disabled={busy || readOnly} onClick={onCheck}>
              Check
            </Button>
          )}
        </div>
      </div>
      <div className="jsonc-editor__body">
        <ol className="jsonc-editor__gutter" aria-hidden="true">
          {lines.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ol>
        <textarea
          ref={textareaRef}
          className="jsonc-editor__textarea"
          aria-label={label}
          aria-invalid={invalid || undefined}
          aria-describedby={footer ? "jsonc-editor-footer" : undefined}
          dir="ltr"
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          rows={rows}
          readOnly={readOnly}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          onKeyDown={onKeyDown}
        />
      </div>
      {footer && (
        <p id="jsonc-editor-footer" className="ui-field__hint">
          <TruncatedText text={footer} maxChars={140} />
        </p>
      )}
      {diagnostics.length > 0 && (
        <ul className="jsonc-editor__diagnostics" aria-label="JSONC diagnostics">
          {diagnostics.map((diagnostic, index) => (
            <li key={`${diagnostic.code}-${index}`} data-severity={diagnostic.severity}>
              <Badge tone={diagnostic.severity === "error" ? "danger" : "warning"}>{diagnostic.code}</Badge>
              <span className="ui-code" dir="ltr">
                <TruncatedText text={diagnostic.pointer || "/"} maxChars={56} dir="ltr" />
              </span>
              <TruncatedText text={diagnostic.message} maxChars={110} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
};
