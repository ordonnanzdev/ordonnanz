import { useEffect, useRef, useState } from "react";
import { coreInstallStatus, type CoreInstallStatus } from "../bridge/client";
import { settingsApi } from "../daemonApi";
import { confirmQuit, registerQuitTip } from "../lifecycle";
import { dismissTip, readDismissedTips } from "../tips";
import { DialogPresence, Button, ContextHelp, Dialog, DialogActions, ErrorBanner, Switch } from "./ui";

const quitTipId = "core:background-on-quit";

type QuitDetails = {
  backgroundEnabled: boolean | undefined;
  terminal: Pick<CoreInstallStatus, "installed" | "path_configured"> | null;
};

export function QuitTipDialog({
  details, busy, error, remember, setRemember, onCancel, onQuit,
}: {
  details: QuitDetails;
  busy: boolean;
  error: string;
  remember: boolean;
  setRemember: (value: boolean) => void;
  onCancel: () => void;
  onQuit: (enable: boolean) => void;
}) {
  return (
    <Dialog open title="Quit Ordonnanz?" onClose={onCancel} footer={
      <DialogActions dismiss={<Button disabled={busy} onClick={onCancel}>Cancel</Button>} actions={
        <>
          <Button disabled={busy} onClick={() => onQuit(false)}>Quit</Button>
          {details.backgroundEnabled === false &&
            <Button variant="primary" loading={busy} onClick={() => onQuit(true)}>Enable background core and quit</Button>}
        </>
      } />
    }>
      {details.backgroundEnabled === false && (
        <p>Keep core running in background is off. Turn it on to keep the core and its active connection running after you quit.</p>
      )}
      {details.backgroundEnabled === undefined && (
        <p>Ordonnanz could not read the background core setting. Open Core to check it before quitting.</p>
      )}
      {(details.terminal?.installed === false || details.terminal?.path_configured === false) && (
        <ContextHelp label="About Terminal access">
          {details.terminal.installed === false ? (
            <p>The standalone core tools are missing from the managed install folder. To use them from Terminal, go to <strong>Core → Install &amp; PATH</strong> and choose <strong>Install core</strong>.</p>
          ) : (
            <p>The installed core tools need to be added to your shell’s PATH. Open <strong>Core → Install &amp; PATH</strong> to configure Terminal access.</p>
          )}
        </ContextHelp>
      )}
      <Switch label="Don’t show again" checked={remember} onChange={setRemember} disabled={busy} />
      {error && <ErrorBanner message={error} />}
    </Dialog>
  );
}

export function QuitTip() {
  const pending = useRef(false);
  const saving = useRef(false);
  const [details, setDetails] = useState<QuitDetails | null>(null);
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    const show = async () => {
      if (pending.current) return;
      pending.current = true;
      try {
        if (readDismissedTips().includes(quitTipId)) {
          await confirmQuit();
          return;
        }
        const [settingsResponse, terminal] = await Promise.all([
          settingsApi.get().catch(() => null),
          coreInstallStatus().catch(() => null),
        ]);
        if (!active) return;
        const backgroundEnabled = settingsResponse?.settings.window.keep_core_running_in_background;
        if (backgroundEnabled && (terminal === null || (terminal.installed && terminal.path_configured))) {
          await confirmQuit();
          return;
        }
        setRemember(false);
        setError("");
        setDetails({ backgroundEnabled, terminal });
      } catch {
        if (active) {
          setDetails({ backgroundEnabled: undefined, terminal: null });
          setError("Ordonnanz could not quit. Try again.");
        }
      }
    };
    window.addEventListener("ordonnanz-quit-requested", show);
    void registerQuitTip().catch(() => undefined);
    return () => {
      active = false;
      window.removeEventListener("ordonnanz-quit-requested", show);
    };
  }, []);

  const cancel = () => {
    if (saving.current) return;
    pending.current = false;
    setDetails(null);
  };

  const quit = async (enable: boolean) => {
    if (saving.current) return;
    saving.current = true;
    setBusy(true);
    setError("");
    try {
      if (enable) {
        const { settings } = await settingsApi.get();
        await settingsApi.update({
          ...settings,
          window: { ...settings.window, keep_core_running_in_background: true },
        });
      }
      if (remember) dismissTip(readDismissedTips(), quitTipId);
      await confirmQuit();
    } catch {
      setError(enable ? "Ordonnanz could not enable the background core and quit. Try again." : "Ordonnanz could not quit. Try again.");
    } finally {
      saving.current = false;
      setBusy(false);
    }
  };

  return <DialogPresence present={details !== null}>
    {details && <QuitTipDialog details={details} busy={busy} error={error} remember={remember} setRemember={setRemember}
      onCancel={cancel} onQuit={(enable) => { void quit(enable); }} />}
  </DialogPresence>;
}
