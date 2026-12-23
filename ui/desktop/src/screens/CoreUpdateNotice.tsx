import { useEffect, useState } from "react";
import {
  coreUpdateApply,
  coreUpdateStatus,
  type CoreUpdateOutcome,
  type CoreUpdateStatus,
} from "../bridge/client";
import { notify } from "../notifications";
import { useI18n } from "../i18n";
import { Button, InlineCode, KeyValue } from "../components/ui";
import { describeFailure } from "./SettingsScreen";

const isHostUnavailable = (failure: unknown): boolean =>
  Boolean(
    failure &&
      typeof failure === "object" &&
      "detail" in failure &&
      (failure as { detail?: { code?: string } }).detail?.code === "EUNAVAILABLE",
  );

export const coreUpdateButtonLabel = (connected: boolean): string =>
  connected ? "Update core and reconnect" : "Update core";

export const coreUpdateProgressText = (connected: boolean): string =>
  connected
    ? "Disconnecting safely, updating the core, and reconnecting…"
    : "Stopping the old core and installing the new core…";

export const coreUpdateOutcomeText = (outcome: CoreUpdateOutcome): string => {
  if (!outcome.updated) return "The core is already up to date.";
  const parts: string[] = [];
  if (outcome.was_connected) {
    parts.push(
      outcome.reconnected
        ? "Core updated and your connection was restored."
        : `Core updated, but reconnecting did not complete: ${outcome.reconnect_error ?? "the connection is still off"}.`,
    );
  } else {
    parts.push("Core updated. Your connection remained off.");
  }
  if (outcome.installed_core_updated) {
    parts.push("Installed core commands were refreshed too.");
  }
  return parts.join(" ");
};

export interface CoreUpdateNoticeProps {
  /** Preloaded status for deterministic screens and tests; omit to query the host. */
  initial?: CoreUpdateStatus | null;
  /** Whether a connection is active or starting before the update. */
  connected?: boolean;
  /** Changes when the connection state changes so the check runs again. */
  refreshKey?: string;
}

export const CoreUpdateNotice = ({
  initial,
  connected = false,
  refreshKey = "",
}: CoreUpdateNoticeProps) => {
  const { formatBytes } = useI18n();
  const [status, setStatus] = useState<CoreUpdateStatus | null>(initial ?? null);
  const [error, setError] = useState("");
  const [applying, setApplying] = useState(false);
  const [outcome, setOutcome] = useState<CoreUpdateOutcome | null>(null);
  const [outcomeError, setOutcomeError] = useState("");

  useEffect(() => {
    if (initial !== undefined) return;
    let alive = true;
    coreUpdateStatus()
      .then((next) => {
        if (!alive) return;
        setStatus(next);
        setError("");
      })
      .catch((failure) => {
        if (!alive || isHostUnavailable(failure)) return;
        setError(describeFailure(failure));
      });
    return () => {
      alive = false;
    };
  }, [initial, refreshKey]);

  const apply = async () => {
    if (applying) return;
    setApplying(true);
    setOutcome(null);
    setOutcomeError("");
    setError("");
    try {
      const result = await coreUpdateApply();
      setOutcome(result);
      coreUpdateStatus()
        .then((next) => setStatus(next))
        .catch(() => undefined);
      notify(
        result.updated
          ? result.was_connected
            ? result.reconnected
              ? "Core updated and the previous connection was restored."
              : "Core updated, but reconnecting did not complete."
            : "Core updated."
          : "The core is already up to date.",
      );
    } catch (failure) {
      setOutcomeError(describeFailure(failure));
    } finally {
      setApplying(false);
    }
  };

  const sizeText = (bytes: number | null | undefined): string =>
    bytes && bytes > 0 ? formatBytes(bytes) : "size unavailable";

  const showOffer = Boolean(status?.update_available);
  if (!showOffer && !outcome && !outcomeError && !error && !applying) return null;

  return (
    <section className="connection-tip core-update-notice" aria-label="Core update">
      <div className="connection-tip__body">
        {showOffer && status && (
          <>
            <strong>Update app core</strong>
            <p>
              {status.running_core_stale
                ? status.installed_core_stale
                  ? "The running core and the installed core commands do not match the core bundled with this app. Updating closes the old core, installs the new one, and refreshes the installed commands."
                  : "The running core does not match the core bundled with this app. Updating closes the old core and installs the new one."
                : "The installed core commands do not match the core bundled with this app. Updating refreshes them."}
              {connected
                ? " Your active connection is disconnected first and reconnected after the new core is ready."
                : " Your connection stays off; nothing is disconnected or reconnected."}
            </p>
            <dl className="core-update-versions">
              <KeyValue label={status.running_core_stale ? "Old core" : "Old installed core"}>
                <span dir="ltr">
                  <InlineCode>
                    {status.running_core_stale
                      ? status.running_version ?? "older build"
                      : status.installed_version ?? "older build"}
                  </InlineCode>{" "}
                  · {sizeText(status.running_core_stale ? status.running_bytes : status.installed_bytes)}
                </span>
              </KeyValue>
              <KeyValue label="New core (bundled)">
                <span dir="ltr">
                  <InlineCode>{status.bundled_version ?? "unknown"}</InlineCode>{" "}
                  · {sizeText(status.bundled_bytes)}
                </span>
              </KeyValue>
            </dl>
            {status.detail && (
              <p className="ui-field__hint" role="note">{status.detail}</p>
            )}
            {applying && (
              <p className="ui-field__hint" role="status">
                {coreUpdateProgressText(connected)}
              </p>
            )}
          </>
        )}
        {error && <p className="ui-field__error" role="alert">{error}</p>}
        {outcomeError && <p className="ui-field__error" role="alert">{outcomeError}</p>}
        {outcome && (
          <p
            className={outcome.updated && outcome.was_connected && !outcome.reconnected ? "ui-field__error" : "core-update-notice__result"}
            role={outcome.updated && outcome.was_connected && !outcome.reconnected ? "alert" : "status"}
          >
            {coreUpdateOutcomeText(outcome)}
          </p>
        )}
      </div>
      <div className="core-update-notice__actions">
        {showOffer && status && (
          <Button
            variant="primary"
            size="sm"
            loading={applying}
            disabled={!status.can_apply || applying}
            onClick={() => void apply()}
          >
            {coreUpdateButtonLabel(connected)}
          </Button>
        )}
        {!showOffer && (outcome || outcomeError) && (
          <Button
            size="sm"
            onClick={() => {
              setOutcome(null);
              setOutcomeError("");
            }}
          >
            Dismiss
          </Button>
        )}
        {error && (
          <Button
            size="sm"
            onClick={() => {
              setError("");
              coreUpdateStatus()
                .then((next) => setStatus(next))
                .catch((failure) => {
                  if (!isHostUnavailable(failure)) setError(describeFailure(failure));
                });
            }}
          >
            Retry check
          </Button>
        )}
      </div>
    </section>
  );
};
