import { useState } from "react";
import { Icon } from "./Icon";

export interface SecretInputProps {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  dir?: "ltr" | "rtl" | "auto";
  placeholder?: string;
  describedBy?: string;
  className?: string;
  readOnly?: boolean;
}

/** Masked-by-default input with a per-field eye/reveal control. */
export interface SecretTextAreaProps {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  rows?: number;
  dir?: "ltr" | "rtl" | "auto";
  describedBy?: string;
}

const maskSecretText = (value: string) => value.replace(/[^\s]/g, "•");

/** Masked-by-default textarea: hidden state is read-only bullets; reveal enables raw local edit. */
export const SecretTextArea = ({
  id,
  label,
  value,
  onChange,
  rows = 3,
  dir,
  describedBy,
}: SecretTextAreaProps) => {
  const [visible, setVisible] = useState(false);
  const action = (visible ? "Hide " : "Show ") + label;
  return (
    <div className="profile-secret-input">
      <textarea
        id={id}
        className="ui-input"
        rows={rows}
        dir={dir}
        value={visible ? value : maskSecretText(value)}
        readOnly={!visible}
        aria-describedby={describedBy}
        spellCheck={false}
        onChange={(event) => {
          if (visible) onChange(event.target.value);
        }}
      />
      <button
        type="button"
        className="ui-icon-button profile-secret-toggle"
        aria-label={action}
        aria-pressed={visible}
        aria-controls={id}
        title={action}
        onClick={() => setVisible((current) => !current)}
      >
        <Icon name={visible ? "eyeOff" : "eye"} size={18} />
      </button>
    </div>
  );
};

export const SecretInput = ({
  id,
  label,
  value,
  onChange,
  dir,
  placeholder,
  describedBy,
  className,
  readOnly,
}: SecretInputProps) => {
  const [visible, setVisible] = useState(false);
  const action = (visible ? "Hide " : "Show ") + label;
  return (
    <div className={"profile-secret-input" + (className ? " " + className : "")}>
      <input
        id={id}
        className="ui-input"
        type={visible ? "text" : "password"}
        dir={dir}
        placeholder={placeholder}
        value={value}
        readOnly={readOnly}
        aria-describedby={describedBy}
        autoComplete="off"
        spellCheck={false}
        onChange={(event) => onChange(event.target.value)}
      />
      <button
        type="button"
        className="ui-icon-button profile-secret-toggle"
        aria-label={action}
        aria-pressed={visible}
        aria-controls={id}
        title={action}
        onClick={() => setVisible((current) => !current)}
      >
        <Icon name={visible ? "eyeOff" : "eye"} size={18} />
      </button>
    </div>
  );
};
