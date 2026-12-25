import type { RecoveryFinding, RecoveryReport } from "../bridge/types";
import { Icon } from "./Icon";
import { describeRecoveryFinding, RecoveryFindingDetails } from "./RecoveryConfirmDialog";
import { Button, Dialog, DialogActions, ErrorBanner, Spinner } from "./ui";

export type RecoverySessionStage =
  | "starting"
  | "stopping"
  | "reconnecting"
  | "confirming"
  | "repairing"
  | "verifying"
  | "complete"
  | "cancelled"
  | "failed";

export type RecoveryLogTone = "info" | "success" | "warn" | "error";

export interface RecoveryLogLine {
  id: number;
  at: number;
  tone: RecoveryLogTone;
  message: string;
}

export interface RecoverySessionState {
  open: boolean;
  stage: RecoverySessionStage;
  statusText: string;
  detail: string;
  logs: RecoveryLogLine[];
  report: RecoveryReport | null;
  finding: RecoveryFinding | null;
  platform: RecoveryReport["platform"];
  busy: boolean;
  error: string;
}

const dialogTitle = (stage: RecoverySessionStage): string => {
  switch (stage) {
    case "confirming":
      return "Recovery needs your confirmation";
    case "complete":
      return "Recovery complete";
    case "cancelled":
      return "Recovery cancelled";
    case "failed":
      return "Recovery needs attention";
    default:
      return "Emergency recovery";
  }
};

const logTime = (at: number): string => {
  const date = new Date(at);
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  const seconds = String(date.getSeconds()).padStart(2, "0");
  return `${hours}:${minutes}:${seconds}`;
};

const stageRunning = (stage: RecoverySessionStage): boolean =>
  stage === "starting" || stage === "stopping" || stage === "reconnecting"
  || stage === "confirming" || stage === "repairing" || stage === "verifying";

export function RecoverySessionDialog({
  session,
  showLogs,
  onConfirm,
  onCancelConfirmation,
  onClose,
}: {
  session: RecoverySessionState;
  showLogs: boolean;
  onConfirm: () => void;
  onCancelConfirmation: () => void;
  onClose: () => void;
}) {
  const description = session.finding
    ? describeRecoveryFinding(session.finding, session.platform)
    : null;
  const confirming = session.stage === "confirming" && description != null;
  const terminal = session.stage === "complete" || session.stage === "cancelled"
    || session.stage === "failed";
  const canDismiss = terminal && session.stage !== "complete" && session.stage !== "cancelled";

  const footer = confirming && description ? (
    <DialogActions
      dismiss={
        <Button disabled={session.busy} onClick={onCancelConfirmation}>
          Cancel recovery
        </Button>
      }
      actions={
        <Button
          variant={description.isMicrosoft ? "danger" : "primary"}
          loading={session.busy}
          onClick={onConfirm}
        >
          {description.confirmLabel}
        </Button>
      }
    />
  ) : canDismiss ? (
    <DialogActions dismiss={null} actions={<Button onClick={onClose}>Close</Button>} />
  ) : undefined;

  return (
    <Dialog
      open={session.open}
      size="wide"
      title={dialogTitle(session.stage)}
      onClose={() => {
        if (confirming) {
          onCancelConfirmation();
        } else if (canDismiss) {
          onClose();
        }
      }}
      footer={footer}
    >
      <div className="recovery-session" data-stage={session.stage}>
        <section className="recovery-session__status" aria-live="polite" aria-atomic="true">
          <div className="recovery-session__headline">
            {stageRunning(session.stage) ? (
              <Spinner label="Recovery running" inline />
            ) : session.stage === "complete" ? (
              <Icon name="check" size={18} />
            ) : (
              <Icon name="info" size={18} />
            )}
            <strong>{session.statusText}</strong>
          </div>
          <p className="ui-field__hint">{session.detail}</p>
          {!showLogs && (
            <p className="recovery-session__note">
              Recovery details are recorded in Logs &amp; events.
            </p>
          )}
        </section>

        {confirming && description && (
          <section className="recovery-session__confirmation" aria-label="Confirmation required">
            <h3>Confirmation required</h3>
            <div className="recovery-confirm">
              <RecoveryFindingDetails description={description} platform={session.platform} />
            </div>
          </section>
        )}

        {session.error && <ErrorBanner message={session.error} />}

        {showLogs && (
          <section className="recovery-session__logs" aria-label="Recovery log">
            <div className="recovery-session__logs-header">
              <h3>Recovery log</h3>
              <span className="ui-field__hint">Also recorded in Logs &amp; events</span>
            </div>
            {session.logs.length === 0 ? (
              <p className="ui-field__hint">Waiting for the first recovery step…</p>
            ) : (
              <ol className="recovery-session__log" role="log" aria-live="off">
                {session.logs.map((line) => (
                  <li key={line.id} className={`recovery-session__log-line recovery-session__log-line--${line.tone}`}>
                    <time dateTime={new Date(line.at).toISOString()}>{logTime(line.at)}</time>
                    <span className="recovery-session__log-tone">{line.tone.toUpperCase()}</span>
                    <span>{line.message}</span>
                  </li>
                ))}
              </ol>
            )}
          </section>
        )}
      </div>
    </Dialog>
  );
}
