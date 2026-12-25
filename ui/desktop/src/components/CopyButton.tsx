import { useEffect, useRef, useState } from "react";
import { Icon } from "./Icon";
import { useTooltip } from "./Tooltip";
import { Button, IconButton } from "./ui";

async function writeClipboard(text: string) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  // Some embedded webviews do not expose the async Clipboard API.
  const previous = document.activeElement;
  const field = document.createElement("textarea");
  field.value = text;
  field.readOnly = true;
  field.className = "ui-visually-hidden";
  document.body.append(field);
  try {
    field.focus({ preventScroll: true });
    field.select();
    if (!document.execCommand("copy")) throw new Error("Clipboard unavailable");
  } finally {
    field.remove();
    if (previous instanceof HTMLElement) previous.focus({ preventScroll: true });
  }
}

export function CopyButton({ label, getText, hint = label, iconOnly = false, disabled = false }: {
  label: string;
  getText: () => string;
  hint?: string;
  iconOnly?: boolean;
  disabled?: boolean;
}) {
  const anchor = useRef<HTMLButtonElement>(null);
  const [feedback, setFeedback] = useState<{ message: string }>();
  const message = feedback?.message ?? "";
  const { triggerProps, tooltip } = useTooltip(anchor, message || hint, !disabled);
  useEffect(() => {
    if (!feedback) return;
    const timer = setTimeout(() => setFeedback(undefined), 2000);
    return () => clearTimeout(timer);
  }, [feedback]);

  const copy = async () => {
    try {
      await writeClipboard(getText());
      setFeedback({ message: "Copied" });
    } catch {
      setFeedback({ message: "Could not copy" });
    }
  };
  const buttonProps = { ...triggerProps, ref: anchor, disabled, onClick: copy, icon: <Icon name="copy" size={16} /> };
  return (
    <>
      {iconOnly
        ? <IconButton {...buttonProps} label={label} title={undefined} />
        : <Button {...buttonProps} aria-label={label}>{message || label}</Button>}
      <span className="ui-visually-hidden" role="status">{message}</span>
      {tooltip}
    </>
  );
}
