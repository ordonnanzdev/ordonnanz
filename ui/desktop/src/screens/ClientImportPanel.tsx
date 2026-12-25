import { useEffect, useState } from "react";
import {
  ContextHelp,
  Badge,
  Button,
  EmptyState,
  ErrorBanner,
  Panel,
  StatusBadge,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import {
  importApi,
  type ImportFromClientResponse,
  type ImportSourcesResponse,
  type ImportSourceView,
} from "../daemonApi";

export const clientImportSummary = (response: ImportFromClientResponse): string => {
  const imported = response.profiles.filter((entry) => entry.status === "imported").length;
  const skipped = response.profiles.filter((entry) => entry.status === "skipped").length;
  const failed = response.profiles.filter((entry) => entry.status === "failed").length;
  const deleted = response.deleted_files.length;
  return `Imported ${imported} profile(s), skipped ${skipped}, failed ${failed}${
    deleted > 0 ? `; deleted ${deleted} source file(s)` : ""
  }.`;
};

export const sourceImportStatus = (response: ImportFromClientResponse): string =>
  response.profiles.some((entry) => entry.status === "imported") ? "pass" : "fail";

const describeFailure = (failure: unknown): string =>
  failure instanceof Error ? failure.message : String(failure);

export interface ClientImportPanelProps {
  embedded?: boolean;
  initialSources?: ImportSourcesResponse;
  initialError?: string;
  initialResult?: ImportFromClientResponse;
  onImported?: () => void;
}

export const ClientImportPanel = ({
  embedded = false,
  initialSources,
  initialError,
  initialResult,
  onImported,
}: ClientImportPanelProps) => {
  const [sources, setSources] = useState<ImportSourcesResponse | null>(initialSources ?? null);
  const [error, setError] = useState<string | null>(initialError ?? null);
  const [result, setResult] = useState<ImportFromClientResponse | null>(initialResult ?? null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(!initialSources && !initialError);
  const [selections, setSelections] = useState<Record<string, string[]>>({});
  const [deleteSource, setDeleteSource] = useState<Record<string, boolean>>({});

  const loadSources = () =>
    importApi
      .sources()
      .then((response) => {
        setSources(response);
        setError(null);
      })
      .catch((failure) => setError(describeFailure(failure)))
      .finally(() => setLoading(false));

  useEffect(() => {
    if (initialSources || initialError) return;
    let alive = true;
    importApi
      .sources()
      .then((response) => {
        if (!alive) return;
        setSources(response);
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [initialSources, initialError]);

  const runImport = (source: ImportSourceView) => {
    setBusy(true);
    setError(null);
    importApi
      .fromClient({
        source_id: source.id,
        profile_ids: selections[source.id] ?? [],
        delete_source: Boolean(deleteSource[source.id]),
      })
      .then((response) => {
        setResult(response);
        onImported?.();
        return loadSources();
      })
      .catch((failure) => setError(describeFailure(failure)))
      .finally(() => setBusy(false));
  };

  const detected = sources?.sources ?? [];
  const notes = sources?.notes ?? [];

  return (
    <Panel
      title={embedded ? "Detected apps" : "Import from other VPN apps"}
      guidance="Copies profiles found in other VPN or proxy apps installed on this computer into ordonnanz. Other apps are not changed unless you choose to delete their profile files after import."
      actions={
        <Button size="sm" shortcut="profiles.client-scan" loading={busy} onClick={() => { void loadSources(); }}>
          Check again
        </Button>
      }
    >
      {error && <ErrorBanner message={error} />}
      {loading ? (
        <p role="status">Looking for importable VPN app data…</p>
      ) : detected.length === 0 ? (
        <EmptyState
          title="No importable VPN app data found"
          description="Open a supported app once so it can create its profile files, or import a share link or JSONC document."
        />
      ) : (
        <div className="client-import-list">
          {detected.map((source) => {
            const importable = source.profiles.filter((profile) => profile.importable).length;
            const selectedCount = selections[source.id]?.length ?? importable;
            const deleting = Boolean(deleteSource[source.id]);
            return (
              <article key={source.id} className="client-import-source">
                <header className="client-import-source__header">
                  <div>
                    <strong>{source.name}</strong>
                    <p className="ui-field__hint" dir="ltr">
                      <TruncatedText text={source.path} maxChars={84} dir="ltr" />
                    </p>
                  </div>
                  <div className="client-import-source__badges">
                    <Badge>{source.profiles.length} profile(s)</Badge>
                    <Badge tone={importable > 0 ? "accent" : "neutral"}>
                      {importable} importable
                    </Badge>
                  </div>
                </header>
                {source.profiles.length === 0 ? (
                  <p className="ui-field__hint">No profiles were found in this source.</p>
                ) : (
                  <ul className="client-import-profiles">
                    {source.profiles.map((profile) => (
                      <li key={profile.id}>
                        <label>
                          <input type="checkbox" disabled={busy || !profile.importable}
                            checked={profile.importable && (selections[source.id]?.includes(profile.id) ?? true)}
                            onChange={(event) => {
                              const ids = selections[source.id] ?? source.profiles.filter((item) => item.importable).map((item) => item.id);
                              setSelections({ ...selections, [source.id]: event.target.checked
                                ? [...ids, profile.id] : ids.filter((id) => id !== profile.id) });
                            }} />
                          <TruncatedText text={profile.name} maxChars={48} focusable={false} />
                        </label>
                        <Badge>{profile.kind}</Badge>
                        <StatusBadge status={profile.importable ? "Can import" : "Skipped"}
                          tone={profile.importable ? "success" : "neutral"} />
                        <span className="ui-field__hint">{profile.detail}</span>
                      </li>
                    ))}
                  </ul>
                )}
                <div className="client-import-actions">
                  <Button
                    size="sm"
                    variant="primary"
                    loading={busy}
                    disabled={selectedCount === 0}
                    onClick={() => runImport(source)}
                  >
                    Import {selectedCount} profile(s)
                  </Button>
                </div>
                {source.delete_source_supported ? (
                  <div className="client-import-delete">
                    <label>
                      <input
                        type="checkbox"
                        checked={deleting}
                        onChange={(event) =>
                          setDeleteSource((previous) => ({
                            ...previous,
                            [source.id]: event.target.checked,
                          }))
                        }
                      />
                      <span>Delete {source.name} profile files after a successful import</span>
                    </label>
                    <p className="ui-field__hint">
                      {deleting
                        ? `On: each ${source.name} profile file that imports successfully is deleted from its profiles folder. This cannot be undone.`
                        : `Off (default): imported files stay in ${source.name}.`}
                    </p>
                  </div>
                ) : (
                  <p className="ui-field__hint">
                    {source.delete_source_note ??
                      `${source.name} data files are kept after import.`}
                  </p>
                )}
                <ContextHelp label="How imported and skipped entries are handled">
                  <p className="ui-field__hint">
                    Beginner tip: entries marked "Can import" are copied into ordonnanz as new
                    profiles. "Skipped" entries stay in the other app and list the reason they were
                    not imported. Imported profiles appear in the list below.
                  </p>
                </ContextHelp>
              </article>
            );
          })}
        </div>
      )}
      {notes.length > 0 && (
        <div className="routing-system-notes" role="note">
          <p className="ui-field__hint">Import notes (partial reads are reported honestly):</p>
          <ul>
            {notes.map((note, index) => (
              <li key={index}>{note}</li>
            ))}
          </ul>
        </div>
      )}
      {result && (
        <div className="profiles-import-result" role="status">
          <p>
            <StatusBadge status={sourceImportStatus(result)} />{" "}
            {clientImportSummary(result)}
          </p>
          {result.profiles.length > 0 && (
            <ul className="client-import-profiles">
              {result.profiles.map((entry, index) => (
                <li key={`${entry.source_profile_id}-${index}`}>
                  <StatusBadge status={entry.status} />
                  <span>
                    {entry.source_name}
                    {entry.profile_name ? ` → ${entry.profile_name}` : ""}
                  </span>
                  <span className="ui-field__hint">{entry.detail}</span>
                </li>
              ))}
            </ul>
          )}
          {result.deleted_files.length > 0 && (
            <p className="ui-field__hint">
              Deleted source files: {result.deleted_files.join(", ")}
            </p>
          )}
          {result.notes.map((note, index) => (
            <p key={`note-${index}`} className="ui-field__hint">{note}</p>
          ))}
        </div>
      )}
    </Panel>
  );
};
