import { useState } from "react";
import { profilesApi } from "../daemonApi";
import type { ProfileView } from "../bridge/types";
import { Button, Dialog, DialogActions, ErrorBanner } from "../components/ui";
import { primaryOutbound, type JsonObject } from "../profileConfig";
import { buildBalancedProfile, parseRoutingConfig } from "../routingConfig";

export const ProfileBalancerSetup = ({
  config,
  profileName,
  onChange,
  disabled = false,
}: {
  config: JsonObject;
  profileName?: string | null;
  onChange: (config: JsonObject) => void;
  disabled?: boolean;
}) => {
  const [open, setOpen] = useState(false);
  const [profiles, setProfiles] = useState<ProfileView[] | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [includePrimary, setIncludePrimary] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const orderedProfiles = (profiles ?? []).filter((profile) => profile.valid && profile.name !== profileName);
  const canIncludePrimary = Boolean(primaryOutbound(config));
  const include = includePrimary && canIncludePrimary;

  const start = () => {
    setOpen(true);
    setProfiles(null);
    setSelected([]);
    setError("");
    setBusy(true);
    void profilesApi.list().then(setProfiles).catch(() => {
      setError("Could not read the saved profiles.");
      setProfiles([]);
    }).finally(() => setBusy(false));
  };

  const create = async () => {
    setBusy(true);
    setError("");
    try {
      const exports = await Promise.all(selected.map((name) => profilesApi.export(name, "config")));
      const sources = exports.map(({ content }) => parseRoutingConfig(content));
      if (sources.some((source) => source === null)) {
        setError("A selected profile could not be read as a routing document.");
        return;
      }
      try {
        onChange(buildBalancedProfile(config, sources.filter((source): source is JsonObject => source !== null), include));
        setOpen(false);
      } catch (failure) {
        setError(failure instanceof Error ? failure.message : "The selected profiles could not be combined.");
      }
    } catch {
      setError("Could not export one of the selected profiles.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button size="sm" variant="secondary" disabled={disabled} onClick={start}>Build a group from saved profiles</Button>
      <Dialog
        open={open}
        title="Build an outbound group"
        onClose={() => { if (!busy) setOpen(false); }}
        footer={<DialogActions dismiss={
          <Button disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
        } actions={
          <Button variant="primary" loading={busy} disabled={busy || selected.length + Number(include) < 2}
            onClick={() => void create()}>Use group in this draft</Button>
        } />}
      >
        <p>Choose profiles with one VLESS outbound each. The new group takes turns among those outbounds and handles unmatched traffic.</p>
        <p className="ui-field__hint">Review the group, then save this profile and connect in Local proxy or System proxy mode.</p>
        {error && <ErrorBanner message={error} />}
        {canIncludePrimary && (
          <label>
            <input type="checkbox" checked={includePrimary} disabled={busy}
              onChange={(event) => setIncludePrimary(event.target.checked)} /> Include this profile’s primary outbound
          </label>
        )}
        <fieldset disabled={busy}>
          <legend>Saved profiles</legend>
          {profiles === null ? <p role="status">Loading saved profiles…</p> : orderedProfiles.length === 0 ? (
            <p className="ui-field__hint">No other valid saved profiles are available.</p>
          ) : orderedProfiles.map((profile) => (
            <label key={profile.name} className="routing-core-field">
              <input type="checkbox" checked={selected.includes(profile.name)}
                onChange={(event) => setSelected((current) => event.target.checked
                  ? [...current, profile.name] : current.filter((name) => name !== profile.name))}
              /> <span dir="auto">{profile.name}</span>
            </label>
          ))}
        </fieldset>
      </Dialog>
    </>
  );
};
