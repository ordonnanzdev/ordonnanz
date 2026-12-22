import { notify } from "../notifications";
import { useEffect, useState } from "react";
import {
  networkApi, profilesApi, settingsApi,
  type ExportResponse, type ImportResponse, type ProfileGroupView, type ProfileGroupsResponse,
  type SubscriptionListResponse, type TrafficUsageResponse,
} from "../daemonApi";
import type { ProfileView } from "../bridge/types";
import { useI18n } from "../i18n";
import { useUiMode } from "../uiMode";
import { shouldPoll } from "../polling";
import {
  Badge, Button, Dialog, DialogActions, EmptyState, ErrorBanner, Panel,
  SelectField, StatusBadge, TextAreaField, TextField,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { SharePanel } from "../share";
import { ClientImportPanel } from "./ClientImportPanel";
import { ActionPopover } from "../components/ActionPopover";
import { ProfileEditorDialog } from "./ProfileEditorDialog";
import { ProfileTestsDialog } from "./ProfileTestsDialog";
import { ProfilesTable, profileColumns, type ProfileColumn } from "./ProfilesTable";
import { describeFailure } from "./SettingsScreen";
import { SubscriptionsPanel } from "./SubscriptionsPanel";

export interface ProfilesScreenProps {
  initialProfiles?: ProfileView[];
  initialGroups?: ProfileGroupsResponse;
  initialGroup?: string;
  initialTrafficUsage?: TrafficUsageResponse;
  initialSubscriptions?: SubscriptionListResponse;
  initialColumns?: string[];
}

type ProfileModal =
  | { kind: "add" | "subscription" | "import" | "external" | "group" }
  | { kind: "edit" | "move" | "copy" | "delete" | "export"; profile: ProfileView }
  | { kind: "test"; profiles: string[] };

const newProfile = JSON.stringify({
  config_version: 1,
  outbounds: [{ type: "vless", tag: "proxy", encryption: "none" }],
  route: { final: "proxy" },
}, null, 2);

function ProfileImportDialog({ group, onImported, onClose }: {
  group: string;
  onImported: (message: string) => void;
  onClose: () => void;
}) {
  const [source, setSource] = useState("");
  const [manualName, setManualName] = useState<string | null>(null);
  const [suggestion, setSuggestion] = useState("");
  const [result, setResult] = useState<ImportResponse>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const name = manualName ?? suggestion;

  useEffect(() => {
    const input = source.trim();
    if (!input.includes("://") || input.startsWith("{")) return;
    let current = true;
    const timer = window.setTimeout(() => {
      void profilesApi.previewLink(input).then(
        (preview) => { if (current) setSuggestion(preview.name); },
        () => { if (current) setSuggestion(""); },
      );
    }, 250);
    return () => { current = false; window.clearTimeout(timer); };
  }, [source]);

  const save = async () => {
    setBusy(true);
    setError("");
    try {
      const response = await profilesApi.import(source.trim(), name.trim() || undefined, group);
      setResult(response);
      if (response.valid) {
        onImported(`Imported ${response.name ?? "profile"} into ${group}.`);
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
    <Dialog open title="Import profile" onClose={() => { if (!busy) onClose(); }}
      footer={<DialogActions dismiss={
        <Button disabled={busy} onClick={onClose}>Cancel</Button>
      } actions={
        <Button shortcut="profiles.import-run" loading={busy} disabled={!source.trim()} variant="primary" onClick={() => { void save(); }}>Import &amp; validate</Button>
      } />}>
      <TextAreaField label="Share link or JSONC configuration" shortcut="profiles.import-source" ltr rows={5}
        value={source} disabled={busy} onChange={(event) => {
          setSuggestion("");
          setSource(event.target.value);
        }} hint={`The profile will be saved in ${group}.`} />
      <TextField label="Profile name" shortcut="profiles.import-name" value={name} disabled={busy}
        onChange={(event) => setManualName(event.target.value)}
        hint="The name is filled from the pasted link when available. You can edit it before importing." />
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
    </Dialog>
  );
}

function ProfileActionDialog({ kind, profile, localGroups, onClose, onChanged }: {
  kind: "move" | "copy" | "delete" | "export";
  profile: ProfileView;
  localGroups: string[];
  onClose: () => void;
  onChanged: (message: string) => void;
}) {
  const targets = kind === "move" ? localGroups.filter((group) => group !== profile.group) : localGroups;
  const [group, setGroup] = useState(targets[0] ?? "");
  const [copyName, setCopyName] = useState(`${profile.name.slice(0, 59)}-copy`);
  const [exported, setExported] = useState<ExportResponse>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const act = async (format: "link" | "config" = "link") => {
    setError("");
    setBusy(true);
    try {
      if (kind === "export") {
        setExported(await profilesApi.export(profile.name, format));
        return;
      }
      if (kind === "delete") {
        await profilesApi.remove(profile.name);
        onChanged("Profile deleted.");
      } else if (kind === "move") {
        await profilesApi.assignGroup(profile.name, group);
        onChanged(`Profile moved to ${group}.`);
      } else {
        const { content } = await profilesApi.export(profile.name, "config");
        const response = await profilesApi.import(content, copyName.trim(), group);
        if (!response.valid) throw new Error("The copied configuration did not pass validation.");
        onChanged(`Profile copied to ${group}.`);
      }
      onClose();
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setBusy(false);
    }
  };

  const title = { move: "Move profile", copy: "Copy profile", delete: "Delete profile", export: "Export profile" }[kind];
  return (
    <Dialog open title={title} size={kind === "export" ? "wide" : "default"}
      onClose={() => { if (!busy) onClose(); }} footer={<DialogActions dismiss={
        <Button disabled={busy} onClick={onClose}>{kind === "export" ? "Close" : "Cancel"}</Button>
      } actions={kind === "export" ? <>
          <Button shortcut="profiles.export-link" loading={busy} onClick={() => { void act("link"); }}>Export link and QR</Button>
          <Button shortcut="profiles.export-config" loading={busy} onClick={() => { void act("config"); }}>Export config</Button>
        </> : (
          <Button loading={busy} variant={kind === "delete" ? "danger" : "primary"}
            disabled={kind === "delete" ? profile.active : !group || (kind === "copy" && !copyName.trim())}
            onClick={() => { void act(); }}>{title}</Button>
        )} />}>
      {error && <ErrorBanner message={error} />}
      <p className="ui-field__hint">
        {kind === "delete" ? <>Permanently remove <bdi>{profile.name}</bdi> from this device?</> : <bdi>{profile.name}</bdi>}
      </p>
      {(kind === "move" || kind === "copy") && (
        <>
          <SelectField shortcut="profiles.assign-group" label="Destination group" value={group} disabled={busy}
            onChange={(event) => setGroup(event.target.value)}>
            {!targets.length && <option value="">No other local group</option>}
            {targets.map((target) => <option key={target}>{target}</option>)}
          </SelectField>
          {kind === "copy" && <TextField label="New profile name" value={copyName} disabled={busy}
            onChange={(event) => setCopyName(event.target.value)} />}
        </>
      )}
      {exported?.format === "link" && <SharePanel link={exported.content} />}
      {exported?.format === "config" && <TextAreaField label="Exported configuration" ltr readOnly rows={8} value={exported.content} />}
    </Dialog>
  );
}

export function ProfilesScreen({
  initialProfiles, initialGroups, initialGroup, initialTrafficUsage, initialSubscriptions, initialColumns,
}: ProfilesScreenProps) {
  const { t, formatBytes } = useI18n();
  const { isAdvanced } = useUiMode();
  const [profiles, setProfiles] = useState(initialProfiles ?? []);
  const [groups, setGroups] = useState<ProfileGroupView[]>(initialGroups?.groups ?? []);
  const [traffic, setTraffic] = useState(initialTrafficUsage);
  const [selectedGroup, setSelectedGroup] = useState<string | null>(initialGroup ?? null);
  const [modal, setModal] = useState<ProfileModal | null>(null);
  const [newGroup, setNewGroup] = useState("");
  const [loading, setLoading] = useState(!initialProfiles);
  const [busy, setBusy] = useState(false);
  const [savingColumns, setSavingColumns] = useState(false);
  const [savedColumns, setSavedColumns] = useState(initialColumns);
  const [testUrl, setTestUrl] = useState<string>();
  const [error, setError] = useState("");
  const [results, setResults] = useState<Record<string, string>>({});

  const refresh = async (newSelection?: string) => {
    const [nextProfiles, nextGroups, nextTraffic] = await Promise.all([
      profilesApi.list(), profilesApi.groups(), networkApi.trafficUsage().catch(() => undefined),
    ]);
    setProfiles(nextProfiles);
    setGroups(nextGroups.groups);
    if (nextTraffic) setTraffic(nextTraffic);
    setSelectedGroup((old) => {
      const desired = newSelection ?? old;
      return nextGroups.groups.some((group) => group.name === desired) ? desired : null;
    });
  };

  useEffect(() => {
    if (initialProfiles) return;
    void refresh()
      .catch((failure) => setError(describeFailure(failure)))
      .finally(() => setLoading(false));
    void settingsApi.get().then(({ settings }) => {
      setSavedColumns(settings.appearance.profile_columns);
      setTestUrl(settings.testing.url);
    }).catch(() => undefined);
    const timer = window.setInterval(() => {
      if (!shouldPoll()) return;
      void networkApi.trafficUsage().then(setTraffic).catch(() => undefined);
    }, 2000);
    return () => window.clearInterval(timer);
  }, [initialProfiles]);

  const reportChanged = (message: string, changedProfile?: string) => {
    if (changedProfile) setResults((previous) => {
      const next = { ...previous };
      delete next[changedProfile];
      return next;
    });
    notify(message);
    void refresh().catch((failure) => setError(describeFailure(failure)));
  };
  const saveColumns = async (columns: ProfileColumn[]) => {
    setSavingColumns(true);
    setError("");
    try {
      const { settings } = await settingsApi.get();
      const saved = await settingsApi.update({
        ...settings, appearance: { ...settings.appearance, profile_columns: columns },
      });
      setSavedColumns(saved.settings.appearance.profile_columns ?? columns);
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setSavingColumns(false);
    }
  };

  const catalog = new Map(groups.map((group) => [group.name, group.subscription_managed === true]));
  if (!catalog.has("local")) catalog.set("local", false);
  for (const profile of profiles) if (!catalog.has(profile.group)) catalog.set(profile.group, false);
  const localGroups = [...catalog].filter(([, managed]) => !managed).map(([name]) => name);
  const subscription = selectedGroup !== null && catalog.get(selectedGroup) === true;
  const destination = selectedGroup && !subscription ? selectedGroup : "local";
  const visible = selectedGroup === null ? profiles : profiles.filter((profile) => profile.group === selectedGroup);
  const testable = visible.filter((profile) => profile.valid).map((profile) => profile.name);
  const usage = new Map(traffic?.profiles.map((row) => [row.profile, row]));
  const close = () => setModal(null);
  const openTest = (profilesToTest: string[]) => setModal({ kind: "test", profiles: profilesToTest });

  const cell = (profile: ProfileView, column: ProfileColumn) => {
    const managed = catalog.get(profile.group) === true;
    switch (column) {
      case "profile":
        return managed ? <TruncatedText text={profile.name} maxChars={42} /> : (
          <button type="button" className="profiles-name-button" onClick={() => setModal({ kind: "edit", profile })}>
            <TruncatedText text={profile.name} maxChars={42} focusable={false} />
          </button>
        );
      case "group":
        return <TruncatedText text={profile.group} maxChars={32} />;
      case "status":
        return <>
          <StatusBadge status={profile.active ? "active" : profile.valid ? "valid" : "error"} />
          {profile.error && <TruncatedText text={profile.error} maxChars={80} />}
        </>;
      case "traffic": {
        const entry = usage.get(profile.name);
        return entry ? <TruncatedText className="profiles-traffic-value" dir="ltr"
          text={`↑ ${formatBytes(entry.bytes_up)} · ↓ ${formatBytes(entry.bytes_down)}`} /> : "—";
      }
      case "outbound":
        return <TruncatedText text={profile.outbound ?? "—"} maxChars={32} dir="ltr" />;
      case "test":
        return results[profile.name] ? <TruncatedText text={results[profile.name]} maxChars={65} /> : "—";
      case "actions":
        return (
          <ActionPopover label={`Actions for ${profile.name}`} rowActions>
            {!managed && <Button size="sm" onClick={() => setModal({ kind: "edit", profile })}>Edit profile</Button>}
            <Button size="sm" disabled={!profile.valid} onClick={() => openTest([profile.name])}>Test profile</Button>
            {managed ? (
              <Button size="sm" onClick={() => setModal({ kind: "copy", profile })}>Copy to local group</Button>
            ) : (
              <Button size="sm" disabled={localGroups.length < 2} onClick={() => setModal({ kind: "move", profile })}>Move group</Button>
            )}
            <Button size="sm" onClick={() => setModal({ kind: "export", profile })}>Export profile</Button>
            {!managed && <Button size="sm" variant="danger" disabled={profile.active}
              onClick={() => setModal({ kind: "delete", profile })}>Delete profile</Button>}
          </ActionPopover>
        );
    }
  };

  return (
    <div className="profiles-screen">
      <Panel title={t("profiles.title")} shortcut="profiles.list">
        {error && <ErrorBanner message={error} />}
        <div className="profiles-toolbar">
          <ActionPopover label="Add" shortcut="profiles.add">
            <Button size="sm" disabled={subscription} onClick={() => setModal({ kind: "add" })}>Add profile</Button>
            <Button size="sm" onClick={() => setModal({ kind: "subscription" })}>Add subscription</Button>
            <Button size="sm" onClick={() => setModal({ kind: "group" })}>New local group</Button>
            {subscription && <p className="ui-field__hint">Select a local group to add profiles.</p>}
          </ActionPopover>
          {!subscription && <Button shortcut="profiles.import-toggle" onClick={() => setModal({ kind: "import" })}>Import profile</Button>}
          <Button shortcut="profiles.client-import" onClick={() => setModal({ kind: "external" })}>Import from other VPN apps</Button>
          <Button shortcut="profiles.test" disabled={!testable.length} onClick={() => openTest(testable)}>Test profiles</Button>
          <Button shortcut="profiles.refresh" loading={busy} onClick={() => {
            setBusy(true); setError("");
            void refresh().catch((failure) => setError(describeFailure(failure))).finally(() => setBusy(false));
          }}>{t("common.refresh")}</Button>
        </div>
        <nav className="profiles-toolbar" aria-label="Profile groups" data-shortcut="profiles.groups">
          <Button size="sm" aria-pressed={selectedGroup === null} onClick={() => setSelectedGroup(null)}>All profiles</Button>
          {[...catalog].map(([name, managed]) => (
            <Button key={name} size="sm" aria-pressed={selectedGroup === name} onClick={() => setSelectedGroup(name)}>
              <TruncatedText text={name} maxChars={28} focusable={false} />{managed && " · Subscription"}
            </Button>
          ))}
        </nav>
        {subscription && selectedGroup && (
          <SubscriptionsPanel key={selectedGroup} mode="group" group={selectedGroup} initial={initialSubscriptions}
            onProfilesChanged={refresh} />
        )}
        {loading ? <p role="status">Loading profiles…</p> : visible.length === 0 ? (
          <EmptyState title="No profiles in this group" description={subscription
            ? "Use Update now to fetch profiles from the subscription." : "Use Add or Import profile to save a configuration."} />
        ) : (
          <ProfilesTable profiles={visible} columns={profileColumns(savedColumns, isAdvanced)} saving={savingColumns}
            onColumns={(columns) => { void saveColumns(columns); }} cell={cell} />
        )}
      </Panel>
      {modal?.kind === "subscription" && (
        <Dialog open title="Add subscription" size="wide" onClose={close}>
          <SubscriptionsPanel mode="add" onClose={close} initial={initialSubscriptions} onProfilesChanged={async (name) => {
            await refresh(name);
            if (name) { notify(`Subscription ${name} added.`); close(); }
          }} />
        </Dialog>
      )}
      {modal?.kind === "import" && <ProfileImportDialog group={destination} onImported={reportChanged} onClose={close} />}
      {modal?.kind === "external" && (
        <Dialog open title="Import from other VPN apps" size="wide" onClose={close} footer={<Button onClick={close}>Close</Button>}>
          <ClientImportPanel embedded onImported={() => reportChanged("Profile list refreshed.")} />
        </Dialog>
      )}
      {modal?.kind === "add" && (
        <ProfileEditorDialog open name={null} createInGroup={destination} initialSource={newProfile} onClose={close}
          onSaved={(name) => reportChanged(`Profile ${name} added to ${destination}.`)} />
      )}
      {modal?.kind === "edit" && (
        <ProfileEditorDialog open name={modal.profile.name} onClose={close} onSaved={(name) => reportChanged("Profile saved.", name)} />
      )}
      {modal && "profile" in modal && modal.kind !== "edit" && (
        <ProfileActionDialog kind={modal.kind} profile={modal.profile} localGroups={localGroups} onClose={close}
          onChanged={(message) => reportChanged(message, modal.kind === "delete" ? modal.profile.name : undefined)} />
      )}
      {modal?.kind === "test" && (
        <ProfileTestsDialog profiles={modal.profiles} defaultUrl={testUrl} onClose={close}
          onResult={(name, summary) => setResults((previous) => ({ ...previous, [name]: summary }))} />
      )}
      {modal?.kind === "group" && (
        <Dialog open title="New local group" onClose={() => { if (!busy) close(); }} footer={<DialogActions dismiss={
          <Button disabled={busy} onClick={close}>Cancel</Button>
        } actions={
          <Button variant="primary" shortcut="profiles.groups-add" loading={busy} disabled={!newGroup.trim()} onClick={() => {
            setBusy(true);
            setError("");
            const name = newGroup.trim();
            void profilesApi.createGroup(name).then((response) => {
              setGroups(response.groups);
              setSelectedGroup(name);
              setNewGroup("");
              close();
            }).catch((failure) => setError(describeFailure(failure))).finally(() => setBusy(false));
          }}>Add group</Button>
        } />}>
          {error && <ErrorBanner message={error} />}
          <TextField label="Group name" shortcut="profiles.groups-new-name" value={newGroup}
            maxLength={64} disabled={busy} onChange={(event) => setNewGroup(event.target.value)} />
        </Dialog>
      )}
    </div>
  );
}
