import { notify } from "../notifications";
import {
  cancelProfileTests, clearFinishedProfileTests, clearProfileTestResult,
  hasFinishedProfileTest, useProfileTests, type ProfileTestResult,
} from "../profileTests";
import { useEffect, useState } from "react";
import {
  networkApi, profilesApi, settingsApi,
  type ExportResponse, type ProfileGroupView, type ProfileGroupsResponse,
  type SubscriptionListResponse, type TrafficUsageResponse,
} from "../daemonApi";
import type { ProfileView } from "../bridge/types";
import { useI18n } from "../i18n";
import { useUiMode } from "../uiMode";
import { shouldPoll } from "../polling";
import {
  DialogPresence,
  Button, Dialog, DialogActions, EmptyState, ErrorBanner, Panel,
  SelectField, StatusBadge, TextAreaField, TextField, Toolbar,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { SharePanel } from "../share";
import { ClientImportPanel } from "./ClientImportPanel";
import { ActionPopover } from "../components/ActionPopover";
import { Icon } from "../components/Icon";
import { PROFILES_CHANGED_EVENT } from "../components/SidebarProfiles";
import { ProfileImportDialog } from "./ProfileImportDialog";
import { ProfileEditorDialog } from "./ProfileEditorDialog";
import { ProfileTestChecks, ProfileTestsDialog } from "./ProfileTestsDialog";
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
  openImportRequest?: number;
  onImportRequestHandled?: () => void;
}

type ProfileModal =
  | { kind: "add" | "import" | "external" | "group" | "test-results" }
  | { kind: "subscription" }
  | { kind: "edit" | "move" | "copy" | "delete" | "export"; profile: ProfileView }
  | { kind: "test"; profiles: string[] }
  | { kind: "test-result"; name: string };

const newProfile = JSON.stringify({
  config_version: 1,
  outbounds: [{ type: "vless", tag: "proxy", encryption: "none" }],
  route: { final: "proxy" },
}, null, 2);

function ProfileTestCell({ result, onDetails }: { result?: ProfileTestResult; onDetails: () => void }) {
  if (!result) return <span className="profiles-test-summary">Not tested</span>;
  const passed = result.checks.filter((check) => check.status === "pass").length;
  const singleCheck = result.total === 1 ? result.checks[0] : undefined;
  const status = result.status === "finished" ? (
    passed === result.total ? "Passed" : result.checks.some((check) => check.status === "fail") ? "Failed" : "Incomplete"
  ) : {
    queued: "Queued", running: "Running", interrupted: "Interrupted", cancelled: "Cancelled",
  }[result.status];
  const tone = status === "Passed" ? "success" : status === "Failed" ? "danger" : status === "Cancelled" ? "neutral" : "warning";
  const summary = singleCheck?.summary ?? (result.total > 1 && result.status !== "queued"
    ? result.status === "running" ? `${result.checks.length}/${result.total} checks complete` : `${passed}/${result.total} checks passed`
    : undefined);
  return (
    <div className="profiles-test-cell">
      <StatusBadge status={status} tone={tone} />
      {summary && <TruncatedText className="profiles-test-summary" text={summary} maxChars={65} />}
      {(result.checks.length > 0 || result.error) && <Button size="sm" onClick={onDetails}>Details</Button>}
    </div>
  );
}

function ProfileTestDetails({ result }: { result: ProfileTestResult }) {
  return <>
    {result.status === "queued" && <p role="status">This profile is queued.</p>}
    {result.status === "running" && <p role="status">This profile is being tested.</p>}
    {result.status === "cancelled" && <p role="status">Tests cancelled.</p>}
    {result.error && <ErrorBanner message={result.error} />}
    <ProfileTestChecks result={result} />
  </>;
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
  openImportRequest, onImportRequestHandled,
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
  const tests = useProfileTests();
  const selectedResult = modal?.kind === "test-result" ? tests.results.get(modal.name) : undefined;
  const allTestResults = modal?.kind === "test-results" ? profiles.flatMap(({ name }) => {
    const result = tests.results.get(name);
    return result ? [{ name, result }] : [];
  }) : [];
  const columns = profileColumns(savedColumns, isAdvanced);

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
    if (typeof window !== "undefined") window.dispatchEvent(new Event(PROFILES_CHANGED_EVENT));
  };

  useEffect(() => {
    if (!openImportRequest) return;
    setModal({ kind: "import" });
    onImportRequestHandled?.();
  }, [openImportRequest, onImportRequestHandled]);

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
    if (changedProfile) clearProfileTestResult(changedProfile);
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
  const completedTests = visible.filter((profile) => hasFinishedProfileTest(tests.results.get(profile.name)));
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
        return <ProfileTestCell result={tests.results.get(profile.name)}
          onDetails={() => setModal({ kind: "test-result", name: profile.name })} />;
      case "actions":
        return (
          <ActionPopover label={`Actions for ${profile.name}`} rowActions>
            {!managed && <Button size="sm" icon={<Icon name="pencil" size={15} />} onClick={() => setModal({ kind: "edit", profile })}>Edit profile</Button>}
            <Button size="sm" icon={<Icon name="activity" size={15} />} disabled={!profile.valid || tests.running} onClick={() => openTest([profile.name])}>Test profile</Button>
            {hasFinishedProfileTest(tests.results.get(profile.name)) &&
              <Button size="sm" icon={<Icon name="refresh" size={15} />} onClick={() => clearFinishedProfileTests([profile.name])}>Clear test result</Button>}
            {!columns.includes("test") && tests.results.has(profile.name) &&
              <Button size="sm" icon={<Icon name="chart" size={15} />} onClick={() => setModal({ kind: "test-result", name: profile.name })}>View test result</Button>}
            {managed ? (
              <Button size="sm" icon={<Icon name="copy" size={15} />} onClick={() => setModal({ kind: "copy", profile })}>Copy to local group</Button>
            ) : (
              <Button size="sm" icon={<Icon name="waypoints" size={15} />} disabled={localGroups.length < 2} onClick={() => setModal({ kind: "move", profile })}>Move group</Button>
            )}
            <Button size="sm" icon={<Icon name="download" size={15} />} onClick={() => setModal({ kind: "export", profile })}>Export profile</Button>
            {!managed && <hr className="ui-action-popover__separator" role="separator" />}
            {!managed && <Button size="sm" variant="danger" icon={<Icon name="trash" size={15} />} disabled={profile.active}
              onClick={() => setModal({ kind: "delete", profile })}>Delete profile</Button>}
          </ActionPopover>
        );
    }
  };

  return (
    <div className="profiles-screen">
      <Panel title={t("profiles.title")} shortcut="profiles.list">
        {error && <ErrorBanner message={error} />}
        <Toolbar className="profiles-actions ui-action-surface" label="Profile actions">
          <div className="profiles-toolbar" role="group" aria-label="Add and import profiles">
            <ActionPopover label="Add" shortcut="profiles.add">
              <Button size="sm" icon={<Icon name="plus" size={15} />} disabled={subscription} onClick={() => setModal({ kind: "add" })}>Add profile</Button>
              <Button size="sm" icon={<Icon name="layers" size={15} />} onClick={() => setModal({ kind: "group" })}>New local group</Button>
              {subscription && <p className="ui-field__hint">Select a local group to add profiles.</p>}
            </ActionPopover>
            {!subscription && <Button shortcut="profiles.import-toggle" onClick={() => setModal({ kind: "import" })}>Import profile</Button>}
            <ActionPopover label="More add options">
              <Button size="sm" icon={<Icon name="plus" size={15} />} shortcut="profiles.subscriptions-add" onClick={() => setModal({ kind: "subscription" })}>Add subscription</Button>
              <Button size="sm" icon={<Icon name="download" size={15} />} shortcut="profiles.client-import" onClick={() => setModal({ kind: "external" })}>Import from other VPN apps</Button>
            </ActionPopover>
          </div>
          <div className="profiles-toolbar profiles-actions__tools" role="group" aria-label="Test and refresh profiles">
            <Button shortcut="profiles.test" disabled={!testable.length || tests.running} onClick={() => openTest(testable)}>Test profiles</Button>
            {completedTests.length > 0 && (
              <Button onClick={() => clearFinishedProfileTests(completedTests.map((profile) => profile.name))}>
                {selectedGroup === null ? "Clear test results" : "Clear group results"}
              </Button>
            )}
            <Button shortcut="profiles.refresh" loading={busy} onClick={() => {
              setBusy(true); setError("");
              void refresh().catch((failure) => setError(describeFailure(failure))).finally(() => setBusy(false));
            }}>{t("common.refresh")}</Button>
          </div>
        </Toolbar>
        <nav className="ui-segmented profiles-groups" aria-label="Profile groups" data-shortcut="profiles.groups">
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
        {tests.error && <ErrorBanner message={tests.error} />}
        {tests.running && (
          <div className="profiles-test-progress">
            <div className="profiles-test-progress__body">
              <strong role="status">{tests.cancelling ? "Cancelling profile tests…" : "Profile tests running in the background"}</strong>
              <progress max={tests.total} value={tests.completed} aria-label="Profile test progress" />
              <span className="profiles-test-summary">{tests.completed} of {tests.total} profiles complete</span>
            </div>
            <Button size="sm" disabled={tests.cancelling} onClick={cancelProfileTests}>Cancel tests</Button>
          </div>
        )}
        {loading ? <p role="status">Loading profiles…</p> : visible.length === 0 ? (
          <EmptyState title="No profiles in this group" description={subscription
            ? "Use Update now to fetch profiles from the subscription." : "Use Add or Import profile to save a configuration."} />
        ) : (
          <ProfilesTable profiles={visible} columns={columns} saving={savingColumns}
            onColumns={(columns) => { void saveColumns(columns); }}
            onTestDetails={() => setModal({ kind: "test-results" })} cell={cell} />
        )}
      </Panel>
      <DialogPresence present={modal !== null}>
        {(modal?.kind === "import" || modal?.kind === "subscription") && (
          <ProfileImportDialog
            group={destination}
            initialMode={modal.kind}
            initialSubscriptions={initialSubscriptions}
            onImported={(name) => reportChanged(`Imported ${name ?? "profile"} into ${destination}.`)}
            onSubscriptionAdded={refresh}
            onClose={close}
          />
        )}
        {modal?.kind === "external" && (
          <Dialog open title="Import from other VPN apps" size="wide" onClose={close}
            footer={<DialogActions dismiss={<Button onClick={close}>Close</Button>} actions={null} />}>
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
          <ProfileTestsDialog profiles={modal.profiles} defaultUrl={testUrl} onClose={close} />
        )}
        {modal?.kind === "test-results" && (
          <Dialog open title="All profile test results" onClose={close}
            footer={<DialogActions dismiss={<Button onClick={close}>Close</Button>} actions={null} />}>
            {allTestResults.length === 0 ? (
              <EmptyState title="No test results yet" description="Use Test profiles or Test profile to run a check." />
            ) : allTestResults.map(({ name, result }) => (
              <section key={name} className="profiles-test-result-section">
                <h3 className="profiles-test-detail"><bdi>{name}</bdi></h3>
                <ProfileTestDetails result={result} />
              </section>
            ))}
          </Dialog>
        )}
        {modal?.kind === "test-result" && selectedResult && (
          <Dialog open title="Profile test details" onClose={close}
            footer={<DialogActions dismiss={<Button onClick={close}>Close</Button>} actions={
              hasFinishedProfileTest(selectedResult) && <Button onClick={() => {
                clearFinishedProfileTests([modal.name]);
                close();
              }}>Clear test result</Button>
            } />}>
            <strong className="profiles-test-detail"><bdi>{modal.name}</bdi></strong>
            <ProfileTestDetails result={selectedResult} />
          </Dialog>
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
      </DialogPresence>
    </div>
  );
}
