import { useEffect, useState } from "react";
import { profilesApi, type ImportResponse, type SubscriptionListResponse } from "../daemonApi";
import { notify } from "../notifications";
import { Badge, Button, Dialog, DialogActions, ErrorBanner, StatusBadge, TextAreaField, TextField } from "../components/ui";
import { useDesktopLayout } from "../desktopLayout";
import { describeFailure } from "./SettingsScreen";
import { SubscriptionsPanel } from "./SubscriptionsPanel";

/** Shared dialog for a single profile or a provider subscription. */
export function ProfileImportDialog({
  group,
  initialMode = "import",
  initialSubscriptions,
  onImported,
  onSubscriptionAdded,
  onClose,
}: {
  group: string;
  initialMode?: "import" | "subscription";
  initialSubscriptions?: SubscriptionListResponse;
  onImported: (name?: string) => void;
  onSubscriptionAdded: (name: string) => Promise<void>;
  onClose: () => void;
}) {
  const { layout } = useDesktopLayout();
  const [providerUrl, setProviderUrl] = useState<string | null>(initialMode === "subscription" ? "" : null);
  const [source, setSource] = useState("");
  const [manualName, setManualName] = useState<string | null>(null);
  const [suggestion, setSuggestion] = useState("");
  const [result, setResult] = useState<ImportResponse>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const name = manualName ?? suggestion;

  useEffect(() => {
    const input = source.trim();
    if (providerUrl !== null || !input.includes("://") || input.startsWith("{") || /^https?:\/\//i.test(input)) return;
    let current = true;
    const timer = window.setTimeout(() => {
      void profilesApi.previewLink(input).then(
        (preview) => { if (current) setSuggestion(preview.name); },
        () => { if (current) setSuggestion(""); },
      );
    }, 250);
    return () => { current = false; window.clearTimeout(timer); };
  }, [source, providerUrl]);

  const save = async () => {
    if (busy || !source.trim()) return;
    setBusy(true);
    setError("");
    try {
      const response = await profilesApi.import(source.trim(), name.trim() || undefined, group);
      setResult(response);
      if (response.valid) {
        onImported(response.name ?? undefined);
        setSource("");
        setSuggestion("");
        setManualName(null);
        if (!response.diagnostics.length && !response.losses.length) onClose();
      }
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open title={providerUrl === null ? "Import profile" : "Add subscription"}
      guidance={providerUrl === null ? "A provider subscription can add and update a group of profiles." : undefined}
      size={providerUrl === null ? "default" : "wide"} onClose={() => { if (!busy) onClose(); }}
      footer={providerUrl === null && <DialogActions dismiss={
        <Button disabled={busy} onClick={onClose}>Cancel</Button>
      } actions={
        <Button shortcut="profiles.import-run" loading={busy} disabled={!source.trim()} variant="primary" onClick={() => { void save(); }}>Import &amp; validate</Button>
      } />}>
      {providerUrl !== null ? (
        <SubscriptionsPanel mode="add" initial={initialSubscriptions} initialUrl={providerUrl}
          onClose={onClose} onProfilesChanged={async (name) => {
            if (!name) return;
            await onSubscriptionAdded(name);
            notify(`Subscription ${name} added.`);
            onClose();
          }} />
      ) : <>
        <TextAreaField label="Share link or JSONC configuration" shortcut="profiles.import-source" ltr rows={5}
          value={source} disabled={busy} onChange={(event) => {
            setSuggestion("");
            setSource(event.target.value);
          }} essentialHint hint={layout === "compact" ? `Destination: ${group}` : `The profile will be saved in ${group}.`} />
        <TextField label="Profile name" shortcut="profiles.import-name" value={name} disabled={busy}
          onChange={(event) => setManualName(event.target.value)}
          hint="The name is filled from the pasted link when available. You can edit it before importing." />
        <div className="ui-actions-end ui-action-footer"><Button size="sm" disabled={busy} onClick={() => {
          const pasted = source.trim();
          setProviderUrl(/^https?:\/\//i.test(pasted) ? pasted : "");
        }}>Add subscription</Button></div>
        {error && <ErrorBanner message={error} />}
        {result && (
          <div role="status">
            <StatusBadge status={result.valid ? "pass" : "fail"} />
            <ul className="profiles-diagnostics">
              {result.diagnostics.map(({ code, message }, index) => <li key={index}><Badge>{code}</Badge> {message}</li>)}
              {result.losses.map(({ severity, reason }, index) => <li key={result.diagnostics.length + index}><Badge>{severity}</Badge> {reason}</li>)}
            </ul>
          </div>
        )}
      </>}
    </Dialog>
  );
}
