import { useId, useState } from "react";
import { networkApi, type DnsStatusResponse } from "../daemonApi";
import { Button, Dialog, DialogActions, ErrorBanner, Panel, SelectField, TextField } from "../components/ui";
import { useDesktopLayout } from "../desktopLayout";
import { notify } from "../notifications";
import { currentPlatform } from "../platform";
import { describeFailure } from "./SettingsScreen";

type ResolverStatus = Required<DnsStatusResponse>;
type Scope = "remote" | "local";
const scopes = ["remote", "local"] as const;
const labels = { remote: "Remote DNS (proxied names)", local: "Local DNS (direct names)" };
const localAutomaticHelp = "In TUN mode, Local Automatic checks DNS for the country of the applied bypass first. Without a country bypass, it uses Cloudflare to estimate the direct network's country.";
const hints = {
  remote: "Enter a UDP IP address, a tls:// DoT endpoint, or an https:// DoH endpoint. Use DoT or DoH when the profile carries TCP only.",
  local: "Enter an IPv4 or IPv6 address, optionally with a UDP port. The local resolver uses the physical network.",
};
type ResolverDraft = { choice: string; address: string };

export const findResolverOption = (status: ResolverStatus, scope: Scope, id: string) =>
  status.resolver_options.find((option) => option.scope === scope && option.id === id);

function draftFor(status: ResolverStatus, scope: Scope): ResolverDraft {
  const preference = status[`${scope}_preference`];
  return findResolverOption(status, scope, preference)
    ? { choice: preference, address: "" }
    : { choice: "custom", address: preference };
}

const valueOf = (draft: ResolverDraft) =>
  draft.choice === "custom" ? draft.address.trim() : draft.choice;

const renderOption = (option: ResolverStatus["resolver_options"][number]) => (
  <option key={option.id} value={option.id} disabled={!option.available}>
    {option.label}{option.available ? "" : " — unavailable"}
  </option>
);

export function DnsResolverChoices({ status, active, onSaved }: {
  status: ResolverStatus;
  active: boolean;
  onSaved: (status: DnsStatusResponse) => void;
}) {
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const formId = useId();
  const [draft, setDraft] = useState<Record<Scope, ResolverDraft> | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const open = () => {
    setError("");
    setDraft({ remote: draftFor(status, "remote"), local: draftFor(status, "local") });
  };
  const close = () => { if (!saving) setDraft(null); };
  const save = async () => {
    if (!draft || saving) return;
    const remote = valueOf(draft.remote);
    const local = valueOf(draft.local);
    if (!remote || !local) return;
    const changes = {
      ...(remote === status.remote_preference ? {} : { remote }),
      ...(local === status.local_preference ? {} : { local }),
    };
    if (Object.keys(changes).length === 0) {
      close();
      return;
    }
    setSaving(true);
    setError("");
    try {
      onSaved(await networkApi.dnsSetPreferences(changes));
      setDraft(null);
      notify("DNS choices saved.");
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setSaving(false);
    }
  };

  const edit = <Button shortcut="dns.edit" onClick={open}>Edit DNS choices</Button>;
  return (
    <Panel title="DNS resolver choices" shortcut="dns.resolvers"
      actions={edit}
      guidance="Remote DNS uses the tunnel for proxied names. Local DNS stays on the physical network for direct names.">
      <div className="log-table-wrap">
        <table className="ui-table log-table dns-resolver-table">
          <caption className="ui-visually-hidden">Saved DNS resolver choices</caption>
          <thead><tr><th scope="col">Path</th><th scope="col">Resolver</th><th scope="col">Address</th></tr></thead>
          <tbody>{scopes.map((scope) => {
            const preference = status[`${scope}_preference`];
            const option = findResolverOption(status, scope, preference);
            return (
              <tr key={scope}>
                <th scope="row">{compact ? (scope === "remote" ? "Remote DNS" : "Local DNS") : labels[scope]}</th>
                <td>{option?.label ?? "Custom DNS"}</td>
                <td><span dir="ltr">{(option?.address ?? preference) || "—"}</span></td>
              </tr>
            );
          })}</tbody>
        </table>
      </div>
      <Dialog open={active && draft !== null} title="Edit DNS choices" onClose={close}
        footer={<DialogActions dismiss={<Button disabled={saving} onClick={close}>Cancel</Button>}
          actions={<Button type="submit" form={formId} variant="primary" shortcut="dns.apply"
            loading={saving} disabled={!draft || scopes.some((scope) => !valueOf(draft[scope]))}>Apply DNS choices</Button>} />}>
        {error && <ErrorBanner message={error} />}
        {draft && <form id={formId} className="dns-preferences-grid"
          onSubmit={(event) => { event.preventDefault(); void save(); }}>
          {scopes.map((scope) => {
            const current = draft[scope];
            const options = status.resolver_options.filter((option) => option.scope === scope);
            const isCatalogOption = (option: (typeof options)[number]) =>
              scope === "remote" ? ["doh", "dot", "udp"].includes(option.protocol) : option.id.startsWith("udp://");
            const catalogOptions = options.filter(isCatalogOption);
            return (
              <div key={scope} className="dns-preferences-fields">
                <SelectField label={labels[scope]} shortcut={`dns.${scope}`} value={current.choice} disabled={saving}
                  hint={compact && scope === "local" ? localAutomaticHelp : undefined}
                  onChange={(event) => setDraft({ ...draft, [scope]: { ...current, choice: event.target.value } })}>
                  {options.filter((option) => option.id !== "custom" && !isCatalogOption(option)).map(renderOption)}
                  {catalogOptions.length > 0 && (
                    <optgroup label={scope === "remote" ? "Global DNS" : "Iran DNS"}>
                      {catalogOptions.map(renderOption)}
                    </optgroup>
                  )}
                  {options.filter((option) => option.id === "custom").map(renderOption)}
                </SelectField>
                {current.choice === "custom" && (
                  <TextField label={scope === "remote" ? "Remote DNS address" : "Local DNS address"}
                    hint={hints[scope]} ltr required disabled={saving} value={current.address}
                    placeholder={scope === "remote" ? "https://resolver.example/dns-query" : "udp://192.0.2.53:53"}
                    onChange={(event) => setDraft({ ...draft, [scope]: { ...current, address: event.target.value } })} />
                )}
              </div>
            );
          })}
        </form>}
        <p className="ui-field__hint">
          {compact ? "Applying reconnects an active tunnel." : "An active tunnel reconnects to apply the new resolvers."}
          {currentPlatform() === "macos" && " macOS native mode uses them on its next connection."}
        </p>
      </Dialog>
    </Panel>
  );
}
