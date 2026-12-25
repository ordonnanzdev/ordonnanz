import { notify } from "../notifications";
import { useEffect, useState } from "react";
import {
  settingsApi,
  subscriptionsApi,
  type SubscriptionFilters,
  type SubscriptionListResponse,
  type SubscriptionView,
} from "../daemonApi";
import { useI18n } from "../i18n";
import {
  DialogPresence,
  Badge,
  Button,
  Dialog,
  DialogActions,
  EmptyState,
  ErrorBanner,
  Panel,
  StatusBadge,
  Switch,
  TextField,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { SecretInput } from "../components/SecretInput";
import { describeFailure } from "./SettingsScreen";

export interface SubscriptionsPanelProps {
  initial?: SubscriptionListResponse;
  initialUrl?: string;
  defaultAllowPrivate?: boolean;
  onProfilesChanged?: (group?: string) => void | Promise<void>;
  mode?: "all" | "add" | "group";
  group?: string;
  onClose?: () => void;
}

export const formatInterval = (seconds: number): string => {
  if (seconds >= 86400) return `${Math.round(seconds / 86400)}d`;
  if (seconds >= 3600) return `${Math.round(seconds / 3600)}h`;
  if (seconds >= 60) return `${Math.round(seconds / 60)}m`;
  return `${seconds}s`;
};

export const filterSummary = (filters: SubscriptionFilters): string => {
  const parts: string[] = [];
  if (filters.include.length) parts.push(`include: ${filters.include.join(", ")}`);
  if (filters.exclude.length) parts.push(`exclude: ${filters.exclude.join(", ")}`);
  if (filters.protocols.length) parts.push(`protocols: ${filters.protocols.join(", ")}`);
  return parts.length ? parts.join(" · ") : "No filters";
};

export const parsePatternList = (raw: string): string[] =>
  raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);

const SubscriptionUrlReveal = ({ name }: { name: string }) => {
  const [url, setUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (url) {
    return (
      <div className="ui-field">
        <SecretInput
          id={`subscription-url-${name}`}
          label="Subscription URL"
          value={url}
          onChange={() => undefined}
          dir="ltr"
          readOnly
        />
        <p className="ui-field__hint">
          Local and temporary: the provider URL is fetched only on demand and hidden again when you leave this page.
        </p>
        <Button size="sm" variant="ghost" onClick={() => setUrl(null)}>Hide URL</Button>
      </div>
    );
  }
  return (
    <div>
      <Button
        size="sm"
        loading={busy}
        onClick={() => {
          setBusy(true);
          setError(null);
          subscriptionsApi
            .revealUrl(name)
            .then((response) => setUrl(response.url))
            .catch(() => setError("Subscription URL could not be revealed."))
            .finally(() => setBusy(false));
        }}
      >
        Reveal URL locally
      </Button>
      {error && <p className="subscription-card__error" role="alert">{error}</p>}
    </div>
  );
};

const SubscriptionCard = ({
  subscription,
  busy,
  onUpdate,
  onCancel,
  onDelete,
  onEdit,
  showProfiles,
}: {
  subscription: SubscriptionView;
  busy: boolean;
  onUpdate: (name: string) => void;
  onCancel: (name: string) => void;
  onDelete: (name: string) => void;
  onEdit?: () => void;
  showProfiles: boolean;
}) => (
  <article className="subscription-card" aria-label={`Subscription ${subscription.name}`}>
    <header className="subscription-card__header">
      <div>
        <h3><TruncatedText text={subscription.name} maxChars={42} /></h3>
        <p className="ui-field__hint" dir="ltr">
          <TruncatedText text={subscription.url_hash} maxChars={64} dir="ltr" />
        </p>
      </div>
      <StatusBadge status={subscription.status} />
    </header>
    <dl className="subscription-card__meta">
      <div><dt>Interval</dt><dd>{formatInterval(subscription.interval_secs)}</dd></div>
      <div><dt>Profiles</dt><dd>{subscription.profile_count}</dd></div>
      <div><dt>Revision</dt><dd>{subscription.last_revision}</dd></div>
      <div><dt>Enabled</dt><dd>{subscription.enabled ? "Yes" : "No"}</dd></div>
      <div><dt>Private network</dt><dd>{subscription.allow_private ? "Allowed" : "Blocked"}</dd></div>
    </dl>
    <p className="ui-field__hint">
      <TruncatedText text={filterSummary(subscription.filters)} maxChars={90} />
    </p>
    {subscription.last_error && (
      <p className="subscription-card__error" role="alert">
        <TruncatedText text={subscription.last_error} maxChars={100} />
      </p>
    )}
    {showProfiles && <div className="subscription-card__profiles">
      {subscription.profile_ids.length === 0 ? (
        <span className="ui-field__hint">No profiles downloaded yet.</span>
      ) : (
        subscription.profile_ids.map((id) => <Badge key={id}>{id}</Badge>)
      )}
    </div>}
    <SubscriptionUrlReveal name={subscription.name} />
    <div className="subscription-card__actions">
      <div>
        <Button size="sm" disabled={busy || subscription.status !== "running"} onClick={() => onCancel(subscription.name)}>
          Cancel update
        </Button>
        <Button size="sm" variant="danger" disabled={busy} onClick={() => onDelete(subscription.name)}>
          Delete
        </Button>
      </div>
      <div>
        {onEdit && <Button size="sm" disabled={busy} onClick={onEdit}>Edit settings</Button>}
        <Button size="sm" variant="primary" disabled={busy} onClick={() => onUpdate(subscription.name)}>
          Update now
        </Button>
      </div>
    </div>
  </article>
);

export const SubscriptionsPanel = ({
  initial,
  initialUrl = "",
  defaultAllowPrivate = false,
  onProfilesChanged,
  mode = "all",
  group,
  onClose,
}: SubscriptionsPanelProps) => {
  const { t } = useI18n();
  const [list, setList] = useState<SubscriptionListResponse>(initial ?? { subscriptions: [] });
  const [loading, setLoading] = useState(!initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [url, setUrl] = useState(initialUrl);
  const [interval, setIntervalSecs] = useState(3600);
  const [allowPrivate, setAllowPrivate] = useState(defaultAllowPrivate);
  const [enabled, setEnabled] = useState(true);
  const [include, setInclude] = useState("");
  const [exclude, setExclude] = useState("");
  const [protocols, setProtocols] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const visible = group === undefined ? list.subscriptions : list.subscriptions.filter((subscription) => subscription.name === group);

  const refresh = async () => {
    const response = await subscriptionsApi.list();
    setList(response);
  };

  useEffect(() => {
    if (initial) return;
    let alive = true;
    Promise.all([subscriptionsApi.list(), settingsApi.get().catch(() => null)])
      .then(([response, settings]) => {
        if (!alive) return;
        setList(response);
        if (settings) setIntervalSecs(settings.settings.subscriptions.interval_secs);
        setLoading(false);
      })
      .catch((failure) => {
        if (!alive) return;
        setError(describeFailure(failure));
        setLoading(false);
      });
    return () => { alive = false; };
  }, [initial]);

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

  const save = () =>
    void act(async () => {
      const fields = {
        interval_secs: interval,
        enabled,
        allow_private: allowPrivate,
        filters: {
          include: parsePatternList(include),
          exclude: parsePatternList(exclude),
          protocols: parsePatternList(protocols).map((item) => item.toLowerCase()),
        },
      };
      if (editing && group) {
        await subscriptionsApi.update(group, { ...fields, ...(url.trim() ? { url: url.trim() } : {}) });
        await refresh();
        await onProfilesChanged?.();
        setEditing(false);
        setUrl("");
        notify("Subscription settings saved.");
        return;
      }
      const created = await subscriptionsApi.create({ ...fields, name: name.trim(), url: url.trim() });
      try {
        const firstLoad = await subscriptionsApi.updateNow(created.name);
        const firstError = firstLoad.subscription.last_error;
        if (firstError) notify(`Subscription added. First load failed: ${firstError}`);
      } finally {
        await refresh();
        await onProfilesChanged?.(created.name);
      }
      setName("");
      setUrl("");
    });

  const edit = (subscription: SubscriptionView) => {
    setError(null);
    setName(subscription.name);
    setUrl("");
    setIntervalSecs(subscription.interval_secs);
    setAllowPrivate(subscription.allow_private);
    setEnabled(subscription.enabled);
    setInclude(subscription.filters.include.join(", "));
    setExclude(subscription.filters.exclude.join(", "));
    setProtocols(subscription.filters.protocols.join(", "));
    setEditing(true);
  };

  const closeEditor = () => {
    if (busy) return;
    setError(null);
    setEditing(false);
  };

  const update = (subscriptionName: string) =>
    void act(async () => {
      const response = await subscriptionsApi.updateNow(subscriptionName);
      await refresh();
      await onProfilesChanged?.();
      if (response.subscription.status === "updated") {
        notify(`${subscriptionName}: updated (${response.added.length} added, ${response.updated.length} changed, ${response.removed.length} removed).`);
      } else if (response.subscription.last_error) {
        notify(`${subscriptionName}: ${response.subscription.last_error}`);
      } else {
        notify(`${subscriptionName}: ${response.subscription.status}.`);
      }
    });

  const cancel = (subscriptionName: string) =>
    void act(async () => {
      const response = await subscriptionsApi.cancel(subscriptionName);
      notify(response.cancelled ? `Cancellation requested for ${subscriptionName}.` : `No active update for ${subscriptionName}.`);
    });

  const remove = (subscriptionName: string) =>
    void act(async () => {
      const response = await subscriptionsApi.remove(subscriptionName);
      setList(response);
      setConfirmDelete(null);
      await onProfilesChanged?.();
      notify(`Subscription ${subscriptionName} deleted.`);
    });

  const settingsFields = (
    <>
      <div className="settings-fields">
        <TextField label="Name" autoFocus={mode === "add"} shortcut="profiles.subscription-name" value={name} readOnly={editing} maxLength={64}
          hint={editing ? undefined : "A new subscription creates its own group and fetches profiles from the provider."}
          onChange={(event) => setName(event.target.value)} />
        <TextField
          label="Provider URL"
          shortcut="profiles.subscription-url"
          ltr
          value={url}
          placeholder="https://provider.example/sub"
          onChange={(event) => setUrl(event.target.value)}
          hint={editing ? "Leave Provider URL blank to keep the current link." : "Stored only in owner-only daemon state; never returned or logged."}
          essentialHint={editing}
        />
        <TextField
          label="Interval (seconds)"
          shortcut="profiles.subscription-interval"
          type="number"
          min={60}
          max={604800}
          value={interval}
          onChange={(event) => setIntervalSecs(Number(event.target.value))}
        />
      </div>
      <div className="settings-fields">
        <Switch
          checked={enabled} onChange={setEnabled} label="Auto-update"
          hint="Refresh this subscription automatically at the interval above."
          shortcut="profiles.subscription-auto-update"
        />
        <Switch
          checked={allowPrivate}
          onChange={setAllowPrivate}
          shortcut="profiles.subscription-allow-private"
          label="Allow local subscription servers"
          essentialHint={allowPrivate}
          hint="Turn on for a provider hosted on this computer or local network. Leave off for public subscriptions."
        />
      </div>
      <div className="settings-fields">
        <TextField label="Include globs (comma separated)" shortcut="profiles.subscription-include" value={include} onChange={(event) => setInclude(event.target.value)} />
        <TextField label="Exclude globs (comma separated)" shortcut="profiles.subscription-exclude" value={exclude} onChange={(event) => setExclude(event.target.value)} />
        <TextField label="Protocol allowlist (comma separated)" shortcut="profiles.subscription-protocols" value={protocols} onChange={(event) => setProtocols(event.target.value)} />
      </div>
    </>
  );

  if (loading) {
    return <Panel title={t("nav.subscriptions")}><p role="status">Loading subscriptions…</p></Panel>;
  }

  return (
    <div className="subscriptions-panel">
      {error && !editing && <ErrorBanner message={error} />}
      {mode !== "add" && <Panel
        title={mode === "group" ? "Subscription" : t("nav.subscriptions")}
        shortcut="profiles.subscriptions-list"
        guidance="Provider URLs are stored privately by the daemon; lists show only URL hashes and redacted errors."
        actions={mode === "all" && <Button shortcut="profiles.subscriptions-refresh" loading={busy} onClick={() => { void act(refresh); }}>{t("common.refresh")}</Button>}
      >
        {visible.length === 0 ? (
          <EmptyState title="No subscriptions yet" description={mode === "group" ? "Subscription settings are unavailable for this group." : "Add a provider URL, interval and optional filters below."} />
        ) : (
          <div className="subscriptions-grid">
            {visible.map((subscription) => (
              <SubscriptionCard
                key={subscription.name}
                subscription={subscription}
                showProfiles={mode === "all"}
                busy={busy}
                onUpdate={update}
                onCancel={cancel}
                onDelete={(value) => setConfirmDelete(value)}
                onEdit={mode === "group" ? () => edit(subscription) : undefined}
              />
            ))}
          </div>
        )}
        {confirmDelete && (
          <div className="subscriptions-confirm" role="alertdialog" aria-label="Confirm delete subscription">
            <p>
              Delete subscription <TruncatedText text={confirmDelete} maxChars={48} /> and its
              downloaded profiles?
            </p>
            <DialogActions dismiss={
              <Button size="sm" onClick={() => setConfirmDelete(null)}>Cancel</Button>
            } actions={
              <Button size="sm" variant="danger" loading={busy} onClick={() => remove(confirmDelete)}>Delete subscription</Button>
            } />
          </div>
        )}
      </Panel>}

      {mode !== "group" && (
        <Panel title={mode === "add" ? undefined : "Add subscription"} className={mode === "add" ? "subscription-add-form" : undefined}>
          {settingsFields}
          <DialogActions dismiss={onClose && <Button disabled={busy} onClick={onClose}>Cancel</Button>}
            actions={<Button variant="primary" shortcut="profiles.subscription-add" loading={busy}
              disabled={!name.trim() || !url.trim()} onClick={save}>{t("common.add")}</Button>} />
        </Panel>
      )}
      <DialogPresence present={Boolean(editing)}>
        {editing && (
          <Dialog open title="Edit subscription settings" onClose={closeEditor}
            footer={<DialogActions dismiss={<Button disabled={busy} onClick={closeEditor}>Close</Button>}
              actions={<Button variant="primary" shortcut="profiles.subscription-add" loading={busy} onClick={save}>Save settings</Button>} />}>
            {error && <ErrorBanner message={error} />}
            {settingsFields}
          </Dialog>
        )}
      </DialogPresence>
    </div>
  );
};
