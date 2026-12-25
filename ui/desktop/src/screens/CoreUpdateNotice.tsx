import { useEffect, useState } from "react";
import {
  coreUpdateApply,
  coreUpdateStatus,
  type CoreUpdateOutcome,
  type CoreUpdateStatus,
} from "../bridge/client";
import { notify } from "../notifications";
import { useI18n } from "../i18n";
import { currentPlatform, type DesktopPlatform } from "../platform";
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
    ? "Updating the core; keeping the connection up when live update is available…"
    : "Stopping the old core and installing the new core…";

export const coreUpdateOutcomeFailed = (outcome: CoreUpdateOutcome): boolean =>
  outcome.updated &&
  outcome.was_connected &&
  !outcome.live_updated &&
  !outcome.reconnected;

export const coreUpdateNotificationText = (outcome: CoreUpdateOutcome): string => {
  if (!outcome.updated) return "The core is already up to date.";
  if (outcome.live_updated) return "Core updated live without disconnecting.";
  if (outcome.was_connected) {
    return outcome.reconnected
      ? "Core updated and the previous connection was restored."
      : "Core updated, but reconnecting did not complete.";
  }
  return "Core updated.";
};

export const coreUpdateOutcomeText = (outcome: CoreUpdateOutcome): string => {
  if (!outcome.updated) return "The core is already up to date.";
  const parts: string[] = [];
  if (outcome.live_updated) {
    parts.push(
      "Core updated live without disconnecting. New connections use the updated core while existing ones finish on the previous worker.",
    );
  } else if (outcome.was_connected) {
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

export interface CoreUpdateRecoveryGuidance {
  title: string;
  steps: string[];
}

export const coreUpdateRecoveryGuidance = (
  platform: DesktopPlatform,
): CoreUpdateRecoveryGuidance => {
  const title = "If the core update did not finish";
  switch (platform) {
    case "windows":
      return {
        title,
        steps: [
          "Quit ordonnanz from the tray, wait a few seconds, reopen it, and try the update again. This gives the old core and its workers time to stop.",
          "If ordonnanz is running from a temporary or read-only folder, install it in its normal location and update from there. Check that Windows Security (Controlled Folder Access or your antivirus) is not blocking file changes in the ordonnanz install folder, then retry.",
          "If the core is managed by a separate service, restart that service or ask your administrator, then reopen ordonnanz. If only the installed core commands are being refreshed, make sure your user profile's %LOCALAPPDATA%\\ordonnanz folder is writable.",
          "If the updated core still does not start, restart Windows once, reopen ordonnanz, and try Connection → Emergency recovery before updating again. If the same message returns, export diagnostics from Diagnostics and include the exact error.",
        ],
      };
    case "macos":
      return {
        title,
        steps: [
          "Move ordonnanz to Applications and open it from there if you are running it from the installer image, Downloads, or another read-only location; the update must replace files inside the app.",
          "Choose Quit ordonnanz from the menu bar, reopen the app, and try again. If Keep core running in background is on, sign out of macOS and sign in again to restart the background agent and managed core.",
          "If macOS shows a security or permission prompt for ordonnanz, approve it in System Settings → Privacy & Security (or Login Items & Extensions for network extensions), then retry. If installed core commands are being refreshed, make sure ~/.local/bin is writable.",
          "If you run ordonnanzd as a separate service, update and restart it with your service manager. If the updated core still does not start, use Connection → Emergency recovery and export diagnostics from Diagnostics if the error repeats.",
        ],
      };
    case "linux":
      return {
        title,
        steps: [
          "If ordonnanz came from your distribution package, update it with your package manager so the app and bundled core stay matched, then reopen ordonnanz.",
          "If you run the ordonnanzd user service or another service manager, restart it after updating, then reopen the app and try the update again.",
          "If the app or core is in a read-only location, move it somewhere writable. If only the installed core commands are being refreshed, make sure ~/.local/bin is writable by your user.",
          "If the updated core still does not start, use Connection → Emergency recovery, then retry. If the same error returns, export diagnostics from Diagnostics and include the exact message.",
        ],
      };
    default:
      return {
        title,
        steps: [
          "Quit and reopen ordonnanz, then try the update again.",
          "If ordonnanz was installed by a package manager or another installer, update it there so the app and core stay matched.",
          "Check that the app and core folders are writable by your user and approve any operating system permission prompt.",
          "If the updated core still does not start, use Connection → Emergency recovery, then export diagnostics if the error repeats.",
        ],
      };
  }
};

export const CoreUpdateRecovery = ({
  platform = currentPlatform(),
}: {
  platform?: DesktopPlatform;
}) => {
  const guidance = coreUpdateRecoveryGuidance(platform);
  return (
    <div className="core-update-recovery" role="note">
      <strong>{guidance.title}</strong>
      <ol>
        {guidance.steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
    </div>
  );
};

export interface CoreUpdateNoticeProps {
  /** Preloaded status for deterministic screens and tests; omit to query the host. */
  initial?: CoreUpdateStatus | null;
  /** Whether a connection is active or starting before the update. */
  connected?: boolean;
  /** Changes when the connection state changes so the check runs again. */
  refreshKey?: string;
  /** Host platform used to select recovery guidance. */
  platform?: DesktopPlatform;
  /** Preloaded apply error for deterministic screens and tests; omit for live actions. */
  initialOutcomeError?: string;
}

export const CoreUpdateNotice = ({
  initial,
  connected = false,
  refreshKey = "",
  platform = currentPlatform(),
  initialOutcomeError = "",
}: CoreUpdateNoticeProps) => {
  const { formatBytes } = useI18n();
  const [status, setStatus] = useState<CoreUpdateStatus | null>(initial ?? null);
  const [error, setError] = useState("");
  const [applying, setApplying] = useState(false);
  const [outcome, setOutcome] = useState<CoreUpdateOutcome | null>(null);
  const [outcomeError, setOutcomeError] = useState(initialOutcomeError);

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
      notify(coreUpdateNotificationText(result));
    } catch (failure) {
      setOutcomeError(describeFailure(failure));
    } finally {
      setApplying(false);
    }
  };

  const sizeText = (bytes: number | null | undefined): string =>
    bytes && bytes > 0 ? formatBytes(bytes) : "size unavailable";

  const showOffer = Boolean(status?.update_available);
  const reconnectFailed = outcome ? coreUpdateOutcomeFailed(outcome) : false;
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
                ? " Your active connection stays up when live update is supported; otherwise it is disconnected first and restored after the new core is ready."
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
        {outcomeError && (
          <>
            <p className="ui-field__error" role="alert">{outcomeError}</p>
            <CoreUpdateRecovery platform={platform} />
          </>
        )}
        {outcome && (
          <p
            className={reconnectFailed ? "ui-field__error" : "core-update-notice__result"}
            role={reconnectFailed ? "alert" : "status"}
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
