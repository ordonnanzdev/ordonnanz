import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { checkForUpdate, installUpdate, saveUpdateInstaller, stageUpdate, type ReleaseCheck } from "../bridge/client";
import { Button, InlineCode } from "./ui";

const CHECK_INTERVAL_MS = 30 * 60 * 1000;
const UpdateCheckContext = createContext<{
  pending: boolean;
  check: (automatic: boolean) => Promise<void>;
} | null>(null);

export const ReleaseUpdateProvider = ({ children }: { children: ReactNode }) => {
  const [result, setResult] = useState<ReleaseCheck | "error" | null>(null);
  const [pending, setPending] = useState(false);
  const [dismissedVersion, setDismissedVersion] = useState("");
  const [download, setDownload] = useState<{ offer: string; status: "working" | "ready" | "failed" }>();
  const [installError, setInstallError] = useState("");
  const [saved, setSaved] = useState<{ offer: string; filename: string | null }>();
  const inFlight = useRef(false);
  const check = useCallback(async (automatic: boolean) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    if (!automatic) {
      setDismissedVersion("");
      setResult(null);
    }
    try {
      const release = await checkForUpdate(automatic);
      if (!automatic || release.status === "available") setResult(release);
      else if (release.status === "up_to_date") {
        setResult((current) => typeof current === "object" && current?.status === "available" ? null : current);
      }
    } catch {
      if (!automatic) setResult("error");
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }, []);

  const downloadUpdate = async (offer: string, activate = false) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setInstallError("");
    setDownload({ offer, status: "working" });
    try {
      await stageUpdate(offer);
      setDownload({ offer, status: "ready" });
      if (activate) {
        try {
          await installUpdate(offer);
        } catch {
          setInstallError(offer);
        }
      }
    } catch {
      setDownload({ offer, status: "failed" });
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  };

  const install = async (offer: string) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setInstallError("");
    try {
      await installUpdate(offer);
    } catch {
      setInstallError(offer);
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  };

  const saveInstaller = async (offer: string) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    try {
      setSaved({ offer, filename: await saveUpdateInstaller(offer) });
    } catch {
      setSaved({ offer, filename: null });
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  };

  useEffect(() => {
    if (!window.__TAURI_INTERNALS__) return;
    void check(true);
    const timer = window.setInterval(() => void check(true), CHECK_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [check]);

  const available = result && result !== "error" && result.status === "available" ? result : null;
  const downloadState = available && download?.offer === available.offer_id ? download.status : undefined;
  const installerSaved = available && saved?.offer === available.offer_id ? saved : undefined;
  const downloadLabel = downloadState === "working"
    ? "Downloading and verifying…"
    : "Download update";
  const message = result === "error"
    ? "Could not check for updates. Check your connection and try again."
    : result?.status === "unconfigured"
      ? "This build has no update verification key configured."
      : result?.status === "up_to_date"
        ? "You have the latest version for your update channel."
        : "";

  return (
    <UpdateCheckContext.Provider value={{ pending, check }}>
      {available && available.version !== dismissedVersion && (
        <div className="settings-notice">
          <div role="status">
            An update is available{" "}
            <InlineCode>{available.version}</InlineCode>
          </div>
          {available.notes && <details><summary>Release notes</summary><p>{available.notes}</p></details>}
          {downloadState === "ready" ? (
            <>
              <p role="status">Package downloaded and verified. You can save the installer to Downloads.</p>
              <Button disabled={pending} onClick={() => void install(available.offer_id)}>
                Install and restart
              </Button>
              {installError === available.offer_id && (
                <p role="alert">Could not install or restart. Check the VPN and installer permission, or save the installer.</p>
              )}
              <Button disabled={pending || Boolean(installerSaved?.filename)} onClick={() => void saveInstaller(available.offer_id)}>
                Save installer
              </Button>
              {installerSaved && (installerSaved.filename ? (
                <p role="status"><InlineCode>{installerSaved.filename}</InlineCode>{" "}was saved to Downloads. Disconnect the VPN before opening the installer.</p>
              ) : (
                <p role="alert">The installer could not be saved. Check Downloads for an existing copy.</p>
              ))}
            </>
          ) : (
            <>
              <p>Your system may ask for permission. If the app cannot prepare a safe connection handoff, installation will wait.</p>
              <Button disabled={pending} onClick={() => void downloadUpdate(available.offer_id, true)}>
                Download, install and restart
              </Button>
              <Button disabled={pending} onClick={() => void downloadUpdate(available.offer_id)}>
                {downloadLabel}
              </Button>
            </>
          )}
          {downloadState === "failed" && (
            <p role="alert">The package could not be downloaded or verified. Retry or check for updates again.</p>
          )}
          <Button disabled={pending} onClick={() => setDismissedVersion(available.version)}>
            Later
          </Button>
        </div>
      )}
      {message && <p className="settings-notice" role="status">{message}</p>}
      {children}
    </UpdateCheckContext.Provider>
  );
};

export const CheckForUpdatesButton = () => {
  const updates = useContext(UpdateCheckContext);
  if (!updates) return null;
  return (
    <Button disabled={updates.pending} onClick={() => void updates.check(false)}>
      Check for updates
    </Button>
  );
};
