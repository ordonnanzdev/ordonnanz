import { useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import QRCode from "qrcode";
import { Button, Dialog, DialogActions, Panel, TextAreaField, TextField } from "./components/ui";
import { CopyButton } from "./components/CopyButton";
import type { DeepLinkAction } from "./deepLinks";

const cx = (...values: Array<string | false | null | undefined>): string =>
  values.filter(Boolean).join(" ");

export interface QrCodeProps {
  value: string;
  size?: number;
  label: string;
  className?: string;
}

/** Render a real scannable QR code as SVG without an external image request. */
export const QrCode = ({ value, size = 220, label, className }: QrCodeProps) => {
  const matrix = useMemo(() => {
    try {
      const qr = QRCode.create(value, { errorCorrectionLevel: "M" });
      return { size: qr.modules.size, data: qr.modules.data };
    } catch {
      return null;
    }
  }, [value]);
  if (!matrix) {
    return (
      <p className="ui-field__error" role="alert">
        Unable to render QR code for this value.
      </p>
    );
  }
  const quiet = 4;
  const dimension = matrix.size + quiet * 2;
  const cells: string[] = [];
  for (let y = 0; y < matrix.size; y += 1) {
    for (let x = 0; x < matrix.size; x += 1) {
      if (matrix.data[y * matrix.size + x]) {
        cells.push(`M${x + quiet} ${y + quiet}h1v1h-1z`);
      }
    }
  }
  return (
    <svg
      className={cx("ui-qr", className)}
      width={size}
      height={size}
      viewBox={`0 0 ${dimension} ${dimension}`}
      role="img"
      aria-label={label}
      shapeRendering="crispEdges"
    >
      <rect width={dimension} height={dimension} fill="#ffffff" />
      <path d={cells.join(" ")} fill="#0b1120" />
    </svg>
  );
};

export interface SharePanelProps {
  title?: string;
  link: string;
  onImport?: (link: string) => void;
}

export const SharePanel = ({ title = "Share profile", link, onImport }: SharePanelProps) => {
  return (
    <Panel title={title} description="Scan the QR code with another device or copy the link.">
      <div className="share-panel">
        <QrCode value={link} label="Profile share QR code" />
        <div className="share-panel__details">
          <TextField label="Share link" value={link} readOnly ltr onFocus={(event) => event.target.select()} />
          <div className="share-panel__actions">
            <CopyButton label="Copy link" getText={() => link} />
            {onImport && (
              <Button variant="primary" onClick={() => onImport(link)}>
                Import into profiles
              </Button>
            )}
          </div>
          <p className="ui-field__hint">
            Treat share links as credentials: they contain the server UUID/password. They are
            never logged and QR images are rendered locally.
          </p>
        </div>
      </div>
    </Panel>
  );
};

export interface QrImportProps {
  onLink: (link: string) => void;
}

export const QrImport = ({ onLink }: QrImportProps) => {
  const [manual, setManual] = useState("");
  const [status, setStatus] = useState("Paste a share link or decode a QR image.");
  const fileRef = useRef<HTMLInputElement>(null);
  const handleFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const BarcodeDetectorCtor = (globalThis as unknown as {
      BarcodeDetector?: new (options: { formats: string[] }) => {
        detect: (source: ImageBitmapSource) => Promise<Array<{ rawValue: string }>>;
      };
    }).BarcodeDetector;
    if (!BarcodeDetectorCtor) {
      setStatus("This webview cannot decode QR images; paste the link instead.");
      return;
    }
    try {
      const bitmap = await createImageBitmap(file);
      const detector = new BarcodeDetectorCtor({ formats: ["qr_code"] });
      const codes = await detector.detect(bitmap);
      const raw = codes[0]?.rawValue;
      if (raw) {
        setManual(raw);
        onLink(raw);
        setStatus("QR code decoded; review before importing.");
      } else {
        setStatus("No QR code found in that image.");
      }
    } catch {
      setStatus("QR image could not be decoded; paste the link instead.");
    }
  };
  return (
    <Panel title="Import from QR or link" description="Decoded links always require confirmation.">
      <QrImportBody
        manual={manual}
        status={status}
        fileRef={fileRef}
        onManual={setManual}
        onFile={handleFile}
        onImport={() => {
          if (manual.trim()) onLink(manual.trim());
        }}
      />
    </Panel>
  );
};

const QrImportBody = ({
  manual,
  status,
  fileRef,
  onManual,
  onFile,
  onImport,
}: {
  manual: string;
  status: string;
  fileRef: React.RefObject<HTMLInputElement | null>;
  onManual: (value: string) => void;
  onFile: (event: ChangeEvent<HTMLInputElement>) => void;
  onImport: () => void;
}) => (
  <>
    <input
      ref={fileRef}
      type="file"
      accept="image/*"
      aria-label="Choose QR image"
      onChange={onFile}
    />
    <TextAreaField
      label="Share link"
      value={manual}
      ltr
      rows={3}
      onChange={(event) => onManual(event.target.value)}
      hint={status}
    />
    <div>
      <Button variant="primary" disabled={!manual.trim()} onClick={onImport}>
        Review import
      </Button>
    </div>
  </>
);

export const DeepLinkConfirmation = ({
  action,
  onConfirm,
  onCancel,
}: {
  action: DeepLinkAction | null;
  onConfirm: (action: DeepLinkAction) => void;
  onCancel: () => void;
}) => {
  const [confirmed, setConfirmed] = useState(false);
  useEffect(() => {
    setConfirmed(false);
  }, [action]);
  if (!action || !("requires_confirmation" in action)) return null;
  return (
    <Dialog
      open
      title={action.action === "connect" ? "Confirm connection from link" : "Confirm import from link"}
      onClose={onCancel}
      footer={<DialogActions dismiss={
        <Button onClick={onCancel}>Cancel</Button>
      } actions={
        <Button
            variant="primary"
            disabled={!confirmed}
            onClick={() => {
              onConfirm(action);
            }}
          >
            {action.action === "connect" ? "Connect" : "Import profile"}
          </Button>
      } />}
    >
      <label className="ui-switch-row">
        <span>
          {action.action === "connect"
            ? `Enable the connection for ${action.profile ?? "the active profile"}?`
            : "Import this share link into profiles without activating it?"}
        </span>
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(event) => setConfirmed(event.target.checked)}
        />
      </label>
      {action.action === "import" && (
        <p className="ui-code" dir="ltr">
          {action.link.slice(0, 96)}
          {action.link.length > 96 ? "…" : ""}
        </p>
      )}
    </Dialog>
  );
};
