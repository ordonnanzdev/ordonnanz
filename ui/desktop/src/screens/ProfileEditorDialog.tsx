import { notify } from "../notifications";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  profilesApi,
  type CheckResponse,
  type DiagnosticView,
  type ImportResponse,
} from "../daemonApi";
import { useI18n } from "../i18n";
import { useUiMode } from "../uiMode";
import {
  Badge,
  Button,
  Dialog,
  DialogActions,
  ErrorBanner,
  moveTabSelection,
  StatusBadge,
  TextField,
} from "../components/ui";
import { JsoncEditor } from "../components/JsoncEditor";
import { TruncatedText } from "../components/TruncatedText";
import { SharePanel } from "../share";
import { describeFailure } from "./SettingsScreen";
import {
  parseProfileJsonc,
  editProfileJsonc,
  type JsonObject,
} from "../profileConfig";
import { profileLacksHybrid, profilePolicy, SECURITY_TIPS, SecurityPolicyField, SecurityTip } from "../postQuantum";
import { ProfileConfigForm } from "./ProfileConfigForm";

export type EditorMode = "ui" | "json";

export interface ProfileEditorDialogProps {
  open: boolean;
  name: string | null;
  createInGroup?: string;
  onClose: () => void;
  onSaved?: (name: string, response: ImportResponse) => void;
  initialSource?: string;
  initialValidation?: CheckResponse;
  initialResult?: ImportResponse;
  initialLink?: string;
  initialMode?: EditorMode;
}

export const isUnsaved = (source: string, savedSource: string): boolean => source !== savedSource;

export const diagnosticSummary = (diagnostics: DiagnosticView[]): string => {
  const errors = diagnostics.filter((diagnostic) => diagnostic.severity === "error").length;
  const warnings = diagnostics.filter((diagnostic) => diagnostic.severity === "warning").length;
  if (errors === 0 && warnings === 0) return "No diagnostics.";
  return errors + " error(s), " + warnings + " warning(s)";
};

const errorMessage = (failure: unknown): string =>
  failure instanceof Error ? failure.message : describeFailure(failure);

const parseSafe = (source: string): { config: JsonObject | null; error: string | null } => {
  try {
    return { config: parseProfileJsonc(source), error: null };
  } catch (failure) {
    return { config: null, error: errorMessage(failure) };
  }
};

export const ProfileEditorDialog = ({
  open,
  name,
  createInGroup,
  onClose,
  onSaved,
  initialSource,
  initialValidation,
  initialResult,
  initialLink,
  initialMode,
}: ProfileEditorDialogProps) => {
  const { t } = useI18n();
  const { isAdvanced } = useUiMode();
  const creating = createInGroup !== undefined;
  const [source, setSource] = useState(initialSource ?? "");
  const [savedSource, setSavedSource] = useState(initialSource ?? "");
  const [config, setConfig] = useState<JsonObject | null>(() =>
    initialSource === undefined ? null : parseSafe(initialSource).config,
  );
  const [mode, setMode] = useState<EditorMode>(() => {
    if (initialSource !== undefined && parseSafe(initialSource).config === null) return "json";
    return initialMode ?? (isAdvanced && !creating ? "json" : "ui");
  });
  const [modeError, setModeError] = useState<string | null>(() =>
    initialSource === undefined ? null : parseSafe(initialSource).error,
  );
  const [validation, setValidation] = useState<CheckResponse | null>(initialValidation ?? null);
  const [result, setResult] = useState<ImportResponse | null>(initialResult ?? null);
  const [link, setLink] = useState<string | null>(initialLink ?? null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDiscardIntent, setConfirmDiscardIntent] = useState<"close" | "discard" | null>(null);
  const [importLink, setImportLink] = useState("");
  const [draftName, setDraftName] = useState("");
  const nameEditedRef = useRef(false);
  const [previewError, setPreviewError] = useState("");
  const [previewLoading, setPreviewLoading] = useState(false);
  const [showImport, setShowImport] = useState(creating);

  const dirty = useMemo(() => isUnsaved(source, savedSource) || (creating && Boolean(draftName.trim())), [source, savedSource, creating, draftName]);

  const adoptSource = (content: string) => {
    setSource(content);
    setSavedSource(content);
    setLoading(false);
    setError(null);
    setValidation(initialValidation ?? null);
    setResult(initialResult ?? null);
    setLink(initialLink ?? null);
    try {
      const parsed = parseProfileJsonc(content);
      setConfig(parsed);
      setModeError(null);
      setMode(initialMode ?? (isAdvanced && !creating ? "json" : "ui"));
    } catch (failure) {
      setConfig(null);
      setMode("json");
      setModeError(errorMessage(failure));
    }
  };

  useEffect(() => {
    if (!open) return;
    setBusy(false);
    setModeError(null);
    setShowImport(creating);
    setImportLink("");
    setDraftName("");
    nameEditedRef.current = false;
    setPreviewError("");
    setConfirmDiscardIntent(null);
    if (initialSource !== undefined) {
      adoptSource(initialSource);
      return;
    }
    if (!name) {
      setSource("");
      setSavedSource("");
      setConfig(null);
      setLoading(false);
      return;
    }
    let alive = true;
    setLoading(true);
    setError(null);
    setValidation(initialValidation ?? null);
    setResult(initialResult ?? null);
    setLink(initialLink ?? null);
    profilesApi
      .export(name, "config")
      .then((response) => {
        if (!alive) return;
        adoptSource(response.content);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => {
      alive = false;
    };
    // initialSource/name drive loading when the dialog opens.
  }, [open, name, initialSource]);

  useEffect(() => {
    if (!open || !dirty || typeof window === "undefined") return;
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [open, dirty]);

  const act = async (operation: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await operation();
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setBusy(false);
    }
  };

  const switchMode = (nextMode: EditorMode) => {
    if (nextMode === mode) return;
    if (nextMode === "json") {
      setModeError(null);
      setMode("json");
      return;
    }
    try {
      const parsed = parseProfileJsonc(source);
      setConfig(parsed);
      setModeError(null);
      setMode("ui");
    } catch (failure) {
      setModeError(errorMessage(failure));
      document.getElementById("profile-editor-mode-json")?.focus({ preventScroll: true });
    }
  };

  const updateFromForm = (nextConfig: JsonObject) => {
    try {
      setSource(editProfileJsonc(source, nextConfig));
      setConfig(nextConfig);
      setModeError(null);
    } catch (failure) {
      setModeError(errorMessage(failure));
      return;
    }
    setValidation(null);
    setResult(null);
  };

  const validate = () =>
    void act(async () => {
      const response = await profilesApi.check(source);
      setValidation(response);
      notify(response.valid ? "Profile validates cleanly." : "Validation found errors.");
    });

  const format = () =>
    void act(async () => {
      const response = await profilesApi.format(source);
      setSource(response.formatted);
      try {
        setConfig(parseProfileJsonc(response.formatted));
        setModeError(null);
      } catch (failure) {
        setConfig(null);
        setMode("json");
        setModeError(errorMessage(failure));
      }
      setValidation(null);
      notify(response.changed ? "Profile formatted canonically." : "Profile is already formatted.");
    });

  const save = () =>
    void act(async () => {
      if (!creating && !name) return;
      const response = creating
        ? await profilesApi.import(source, draftName.trim(), createInGroup)
        : await profilesApi.update(name ?? "", source);
      setResult(response);
      setValidation({ valid: response.valid, diagnostics: response.diagnostics });
      if (!response.valid) return;
      setSavedSource(source);
      if (creating) {
        onSaved?.(response.name ?? draftName.trim(), response);
        onClose();
      } else {
        notify("Profile saved and previous runtime kept until re-activated.");
        onSaved?.(name ?? "", response);
      }
    });

  const exportLink = () =>
    void act(async () => {
      if (!name) return;
      const response = await profilesApi.export(name, "link");
      setLink(response.content);
      notify("Share link exported.");
    });

  const applyPreview = async (input: string, isCurrent: () => boolean) => {
    try {
      const preview = await profilesApi.previewLink(input);
      if (!isCurrent()) return;
      setSource(preview.source);
      setConfig(parseProfileJsonc(preview.source));
      setMode("ui");
      setModeError(null);
      setValidation(null);
      setPreviewError("");
      setResult({ valid: true, diagnostics: [], losses: preview.losses });
      if (creating && !nameEditedRef.current) setDraftName(preview.name);
      if (!creating) setShowImport(false);
    } catch (failure) {
      if (isCurrent()) setPreviewError(describeFailure(failure));
    } finally {
      if (isCurrent()) setPreviewLoading(false);
    }
  };

  useEffect(() => {
    const input = importLink.trim();
    if (!open || !creating || !input.includes("://")) return;
    let current = true;
    const timer = window.setTimeout(() => { void applyPreview(input, () => current); }, 275);
    return () => { current = false; window.clearTimeout(timer); };
  }, [open, creating, importLink]);

  const importShare = () => void act(() => applyPreview(importLink.trim(), () => true));

  const revertSource = () => {
    setSource(savedSource);
    try {
      setConfig(parseProfileJsonc(savedSource));
      setModeError(null);
    } catch (failure) {
      setConfig(null);
      setMode("json");
      setModeError(errorMessage(failure));
    }
    setValidation(null);
  };

  const discardChanges = () => {
    const intent = confirmDiscardIntent;
    revertSource();
    if (creating) {
      setDraftName("");
      setImportLink("");
      setPreviewError("");
      setPreviewLoading(false);
      nameEditedRef.current = false;
    }
    setConfirmDiscardIntent(null);
    notify("Unsaved changes discarded.");
    if (intent === "close") onClose();
  };

  const requestClose = () => {
    if (busy) return;
    if (dirty) {
      setConfirmDiscardIntent("close");
      return;
    }
    onClose();
  };

  const diagnostics = validation?.diagnostics ?? result?.diagnostics ?? [];
  const visibleConfig = mode === "ui" ? config : parseSafe(source).config;
  const dialogTitle = creating ? "Add profile" : name ? "Edit profile: " + name : "Edit profile";
  const editorHelp = mode === "ui"
    ? "Normal mode shows fields with explanations and choices for the selected protocol and transport."
    : "Advanced JSON lets you edit the whole profile document, including comments, routing rules, DNS and fields not shown in Normal mode.";
  const protocolHelp = "VLESS, VMess AEAD, Trojan, Hysteria 2 and TUIC can relay TCP and UDP with supported settings. AnyTLS, Shadowsocks 2022, SOCKS5 and HTTP CONNECT relay TCP. WireGuard profiles can be saved and edited.";

  return (
    <>
      <Dialog
        open={open}
        title={dialogTitle}
        guidance={!loading && (!error || source) ? (creating ? `${editorHelp} ${protocolHelp}` : editorHelp) : undefined}
        onClose={requestClose}
        size="wide"
        footer={
          loading || (error && !source) ? (
            <Button onClick={requestClose} disabled={busy}>{t("common.close")}</Button>
          ) : (
            <DialogActions dismiss={<>
              <Button shortcut="profiles.editor.close" onClick={requestClose} disabled={busy}>{creating ? "Cancel" : t("common.close")}</Button>
              <Button
                shortcut="profiles.editor.discard-open"
                disabled={!dirty || busy}
                onClick={() => setConfirmDiscardIntent("discard")}
              >
                Discard changes
              </Button>
              {!creating && <Button shortcut="profiles.editor.export-link" onClick={exportLink} disabled={busy}>{t("profiles.export")} link</Button>}
              {!creating && <Button shortcut="profiles.editor.import-toggle" onClick={() => setShowImport((value) => !value)} disabled={busy}>
                {showImport ? "Hide share import" : "Import share link"}
              </Button>}
            </>} actions={<>
              <Button shortcut="profiles.editor.format" loading={busy} onClick={format}>Format</Button>
              <Button shortcut="profiles.editor.check" loading={busy} onClick={validate}>Check</Button>
              <Button shortcut="profiles.editor.save" variant="primary" loading={busy} disabled={!dirty || busy || (creating && (!draftName.trim() || previewLoading || Boolean(previewError)))} onClick={save}>
                {creating ? "Add profile" : t("common.save")}
              </Button>
            </>} />
          )
        }
      >
        {loading ? (
          <p role="status">Loading profile…</p>
        ) : error && !source ? (
          <ErrorBanner
            message={error}
            action={
              <Button
                size="sm"
                onClick={() => {
                  if (!name) return;
                  setLoading(true);
                  setError(null);
                  profilesApi
                    .export(name, "config")
                    .then((response) => adoptSource(response.content))
                    .catch((failure) => {
                      setError(describeFailure(failure));
                      setLoading(false);
                    });
                }}
              >
                {t("common.retry")}
              </Button>
            }
          />
        ) : (
          <>
            {error && <ErrorBanner message={error} />}
            <div className="ui-toolbar profile-editor__toolbar">
              <div className="ui-tabs__list profile-editor__modes" role="tablist" aria-label="Editor mode" aria-orientation="horizontal"
                onKeyDown={moveTabSelection}>
                <button
                  type="button"
                  role="tab"
                  id="profile-editor-mode-ui"
                  data-shortcut="profiles.editor.tab-normal"
                  aria-selected={mode === "ui"}
                  aria-controls="profile-editor-panel"
                  tabIndex={mode === "ui" ? 0 : -1}
                  className={"ui-tabs__tab" + (mode === "ui" ? " ui-tabs__tab--active" : "")}
                  onClick={() => switchMode("ui")}
                >
                  Normal
                </button>
                <button
                  type="button"
                  role="tab"
                  id="profile-editor-mode-json"
                  data-shortcut="profiles.editor.tab-json"
                  aria-selected={mode === "json"}
                  aria-controls="profile-editor-panel"
                  tabIndex={mode === "json" ? 0 : -1}
                  className={"ui-tabs__tab" + (mode === "json" ? " ui-tabs__tab--active" : "")}
                  onClick={() => switchMode("json")}
                >
                  Advanced JSON
                </button>
              </div>
              <div className="profile-editor__actions">
                <StatusBadge status={dirty ? "unsaved" : "saved"} />
              </div>
            </div>
            {mode === "ui" && config && (
              <SecurityPolicyField
                value={profilePolicy(config)}
                inherited
                disabled={busy || previewLoading}
                onChange={(policy) => {
                  const next = { ...config };
                  if (policy) next.security = { post_quantum_policy: policy };
                  else delete next.security;
                  updateFromForm(next);
                }}
              />
            )}
            <SecurityTip tip={SECURITY_TIPS[1]} enabled={open && Boolean(
              visibleConfig && profilePolicy(visibleConfig) !== "require" && profileLacksHybrid(visibleConfig),
            )} />
            {modeError && <ErrorBanner message={modeError} />}
            <div className="editor-meta-row">
              <TextField
                label="Profile name"
                shortcut="profiles.editor.name"
                value={creating ? draftName : name ?? ""}
                readOnly={!creating}
                disabled={busy}
                onChange={(event) => {
                  nameEditedRef.current = true;
                  setDraftName(event.target.value);
                }}
                hint={creating ? `Saved in the ${createInGroup} group.` : "Name used in the profile list."}
              />
            </div>
            {showImport && (
              <div className="profiles-import">
                <TextField
                  label="Share link"
                  shortcut="profiles.editor.share-link"
                  ltr
                  value={importLink}
                  disabled={busy}
                  onChange={(event) => {
                    const value = event.target.value;
                    setImportLink(value);
                    setPreviewError("");
                    setPreviewLoading(creating && value.includes("://"));
                  }}
                  hint="Paste a link to fill the protocol fields. Review the draft before saving."
                />
                {previewLoading && <p role="status">Reading the share link…</p>}
                {previewError && <ErrorBanner message={previewError} />}
                {!creating && <div>
                  <Button
                    variant="primary"
                    shortcut="profiles.editor.apply-import"
                    loading={busy}
                    disabled={!importLink.trim()}
                    onClick={importShare}
                  >
                    Fill fields from link
                  </Button>
                </div>}
              </div>
            )}
            <div className="editor-validation" role="status" aria-live="polite">
              <span>{diagnosticSummary(diagnostics)}</span>
              {validation && (
                <StatusBadge status={validation.valid ? "valid" : "invalid"} />
              )}
            </div>
            {diagnostics.length > 0 && (
              <ul className="profiles-diagnostics" aria-label="Profile diagnostics">
                {diagnostics.map((diagnostic, index) => (
                  <li key={diagnostic.code + "-" + index} data-severity={diagnostic.severity}>
                    <Badge tone={diagnostic.severity === "error" ? "danger" : "warning"}>{diagnostic.code}</Badge>
                    <span className="ui-code" dir="ltr">
                      <TruncatedText text={diagnostic.pointer || "/"} maxChars={56} dir="ltr" />
                    </span>
                    <TruncatedText text={diagnostic.message} maxChars={110} />
                  </li>
                ))}
              </ul>
            )}
            {result?.losses.length ? (
              <ul className="profiles-diagnostics" aria-label="Import losses">
                {result.losses.map((loss, index) => (
                  <li key={loss.pointer + "-" + index}>
                    <Badge tone={loss.severity === "rejected" ? "danger" : "warning"}>{loss.severity}</Badge>
                    <span className="ui-code" dir="ltr">
                      <TruncatedText text={loss.pointer} maxChars={56} dir="ltr" />
                    </span>
                    <TruncatedText text={loss.reason} maxChars={110} />
                  </li>
                ))}
              </ul>
            ) : null}
            <div
              id="profile-editor-panel"
              data-shortcut="profiles.editor.json"
              role="tabpanel"
              aria-labelledby={mode === "ui" ? "profile-editor-mode-ui" : "profile-editor-mode-json"}
            >
              {mode === "ui" && config ? (
                <ProfileConfigForm
                  config={config}
                  profileName={name}
                  disabled={busy || previewLoading}
                  onChange={updateFromForm}
                  onOpenAdvanced={() => switchMode("json")}
                />
              ) : (
                <JsoncEditor
                  label="JSONC configuration (.ordn)"
                  value={source}
                  onChange={(next) => {
                    setSource(next);
                    setModeError(null);
                    setValidation(null);
                    setResult(null);
                  }}
                  diagnostics={diagnostics}
                  rows={22}
                  invalid={Boolean(validation && !validation.valid) || Boolean(error) || Boolean(modeError)}
                  footer="Comments, trailing commas and unknown fields are preserved; validation runs in the daemon checker."
                  onFormat={format}
                  onCheck={validate}
                  busy={busy}
                  secret
                />
              )}
            </div>
            {link && <SharePanel title={"Share link for " + (name ?? "profile")} link={link} />}
          </>
        )}
      </Dialog>
      <Dialog
        open={confirmDiscardIntent !== null}
        title="Discard unsaved changes?"
        onClose={() => setConfirmDiscardIntent(null)}
        footer={<DialogActions dismiss={
          <Button shortcut="profiles.editor.discard-cancel" onClick={() => setConfirmDiscardIntent(null)}>Keep editing</Button>
        } actions={
          <Button shortcut="profiles.editor.discard-confirm" variant="danger" onClick={discardChanges}>Discard changes</Button>
        } />}
      >
        <p>Your edits to this profile have not been saved.</p>
      </Dialog>
    </>
  );
};
