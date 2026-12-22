import { useState } from "react";

const EyeIcon = ({ off }: { off: boolean }) => (
  <svg
    viewBox="0 0 24 24"
    width="18"
    height="18"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    {off ? (
      <>
        <path d="M3 3l18 18" />
        <path d="M10.6 10.6A2 2 0 0 0 13.4 13.4" />
        <path d="M9.9 5.2A10.4 10.4 0 0 1 12 5c5 0 8.4 3.1 9.7 7-.4 1.3-1.1 2.4-2.1 3.4" />
        <path d="M6.3 6.5A11.5 11.5 0 0 0 2.3 12c1.3 3.9 4.7 7 9.7 7 1.5 0 2.9-.3 4.1-.8" />
      </>
    ) : (
      <>
        <path d="M2.3 12C3.6 8.1 7 5 12 5s8.4 3.1 9.7 7c-1.3 3.9-4.7 7-9.7 7S3.6 15.9 2.3 12Z" />
        <circle cx="12" cy="12" r="3" />
      </>
    )}
  </svg>
);

export interface SecretInputProps {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  dir?: "ltr" | "rtl" | "auto";
  placeholder?: string;
  describedBy?: string;
  className?: string;
}

/** Masked-by-default input with a per-field eye/reveal control. */
export const SecretInput = ({
  id,
  label,
  value,
  onChange,
  dir,
  placeholder,
  describedBy,
  className,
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
        <EyeIcon off={visible} />
      </button>
    </div>
  );
};
