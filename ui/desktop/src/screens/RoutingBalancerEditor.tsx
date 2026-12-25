import { useId, useState } from "react";
import { ContextHelp, Badge, Button, Dialog, DialogActions, ErrorBanner, SelectField, TextAreaField, TextField } from "../components/ui";
import { ActionPopover } from "../components/ActionPopover";
import { Icon } from "../components/Icon";
import { TruncatedText } from "../components/TruncatedText";
import { currentPlatform } from "../platform";
import { asObject, cloneProfileConfig, readString, type JsonObject } from "../profileConfig";
import {
  BALANCER_STRATEGIES,
  createRoutingBalancerDraft,
  parseRuleListValue,
  removeRoutingBalancer,
  routingBalancers,
  routingFinalBalancer,
  routingGroupIsUsed,
  routingGroupList,
  routingGroupMembers,
  routingOutbounds,
  saveRoutingBalancer,
  setRoutingFinalBalancer,
} from "../routingConfig";
import { validateRoutingBalancerDraft, validateRoutingProbe } from "../routingFieldHints";

const STRATEGIES = {
  random: ["Random", "Pick an eligible outbound for each new connection."],
  round_robin: ["Round robin", "Take turns among the group members."],
  least_ping: ["Lowest latency", "Prefer the outbound with the fastest recent probe."],
  least_load: ["Most stable", "Prefer outbounds with stable response times and few failed probes."],
} as const;

const vlessTags = (config: JsonObject): string[] => routingOutbounds(config)
  .filter((outbound) => readString(outbound.type) === "vless")
  .map((outbound) => readString(outbound.tag))
  .filter(Boolean);

const updateObservatory = (config: JsonObject, observer: JsonObject | null): JsonObject => {
  const next = cloneProfileConfig(config);
  const route = asObject(next.route) ?? {};
  if (observer) route.observatory = observer;
  else delete route.observatory;
  next.route = route;
  return next;
};

const canonicalObserver = (source: JsonObject): JsonObject => {
  const observer = cloneProfileConfig(source);
  for (const [field, alias] of [
    ["subject_selector", "subjectSelector"], ["probe_url", "probeUrl"],
    ["probe_interval", "probeInterval"], ["enable_concurrency", "enableConcurrency"],
    ["probe", "pingConfig"],
  ]) {
    if (observer[field] === undefined && observer[alias] !== undefined) observer[field] = observer[alias];
    delete observer[alias];
  }
  const probe = asObject(observer.probe);
  if (probe) {
    if (probe.http_method === undefined && probe.httpMethod !== undefined) probe.http_method = probe.httpMethod;
    delete probe.httpMethod;
  }
  return observer;
};

const ProbeSettings = ({
  config, disabled, onChange, required = false, stable = false,
}: EditorProps & { required?: boolean; stable?: boolean }) => {
  const savedObserver = asObject(asObject(config.route)?.observatory);
  const observer = savedObserver && canonicalObserver(savedObserver);
  const burst = readString(observer?.mode) === "burst";
  const probe = asObject(observer?.probe);
  const tags = vlessTags(config);
  const subjects = routingGroupList(observer?.subject_selector);
  const monitored = tags.filter((tag) => subjects.some((prefix) => prefix && tag.startsWith(prefix)));
  const update = (enabled: boolean, updateFields?: (draft: JsonObject) => void) => {
    const draft = cloneProfileConfig(observer ?? {
      mode: stable ? "burst" : "background",
      subject_selector: tags,
    });
    updateFields?.(draft);
    onChange(updateObservatory(config, enabled ? draft : null));
  };
  const setProbeField = (field: string, value: string | number | undefined) =>
    update(true, (draft) => {
      const next = { ...asObject(draft.probe) };
      if (value === undefined || value === "") delete next[field];
      else next[field] = value;
      draft.probe = next;
    });
  return (
    <details className="routing-balancer-wide" open={required ? true : undefined}>
      <summary>Health checks</summary>
      <p className="ui-field__hint">
        Health checks send a small request through each monitored outbound. Lowest latency and Most stable
        use these results. Changing this setting can affect other groups in this profile.
      </p>
      <label>
        <input type="checkbox" checked={Boolean(observer)} disabled={disabled}
          onChange={(event) => update(event.target.checked)} /> Enable health checks
      </label>
      {observer && (
        <div className="routing-core-grid">
          <SelectField label="Probe mode" value={burst ? "burst" : "background"} disabled={disabled}
            hint={burst ? "Keep a sample of recent response times and failures." : "Check whether each outbound can reach the URL."}
            onChange={(event) => update(true, (draft) => {
              const nextMode = event.target.value;
              const oldProbe = asObject(draft.probe);
              draft.mode = nextMode;
              if (nextMode === "burst") {
                draft.probe = { destination: readString(draft.probe_url), interval: readString(draft.probe_interval) || "1m" };
                delete draft.probe_url;
                delete draft.probe_interval;
                delete draft.enable_concurrency;
              } else {
                draft.probe_url = readString(oldProbe?.destination);
                draft.probe_interval = readString(oldProbe?.interval) || "10s";
                delete draft.probe;
              }
            })}
          >
            <option value="background">Periodic reachability</option>
            <option value="burst">Rolling latency and failures</option>
          </SelectField>
          <TextField label="Health probe URL" ltr disabled={disabled}
            hint="Use an HTTP or HTTPS endpoint you expect each outbound to reach."
            value={readString(burst ? probe?.destination : observer.probe_url)}
            onChange={(event) => update(true, (draft) => {
              if (burst) draft.probe = { ...asObject(draft.probe), destination: event.target.value };
              else draft.probe_url = event.target.value;
            })}
          />
          <details className="routing-balancer-wide">
            <summary>Advanced probe settings</summary>
            <div className="routing-core-grid">
              <TextField label="Time between checks" ltr disabled={disabled} placeholder={burst ? "1m" : "10s"}
                hint="Use a duration such as 10s or 1m. Leave blank for the default."
                value={readString(burst ? probe?.interval : observer.probe_interval)}
                onChange={(event) => update(true, (draft) => {
                  const value = event.target.value;
                  if (burst) {
                    const nextProbe = asObject(draft.probe) ?? {};
                    if (value) nextProbe.interval = value;
                    else delete nextProbe.interval;
                    draft.probe = nextProbe;
                  } else if (value) draft.probe_interval = value;
                  else delete draft.probe_interval;
                })}
              />
              <TextField label="Probe outbound prefixes" ltr disabled={disabled}
                key={routingGroupList(observer.subject_selector).join(",")}
                defaultValue={routingGroupList(observer.subject_selector).join(", ")}
                hint="Comma-separated tag prefixes. A prefix can match more than one outbound."
                onBlur={(event) => {
                  const prefixes = parseRuleListValue(event.target.value);
                  if (prefixes.join(",") !== routingGroupList(observer.subject_selector).join(",")) {
                    update(true, (draft) => { draft.subject_selector = prefixes; });
                  }
                }}
              />
              {burst ? <>
                <TextField label="Probe timeout" ltr placeholder="5s" disabled={disabled}
                  value={readString(probe?.timeout)} hint="How long to wait for each check."
                  onChange={(event) => setProbeField("timeout", event.target.value)} />
                <TextField label="Samples to keep per outbound" type="number" min={1} max={1024} step={1}
                  disabled={disabled} placeholder="10" value={typeof probe?.sampling === "number" ? String(probe.sampling) : ""}
                  hint="Use a whole number from 1 to 1024. The default is 10."
                  onChange={(event) => setProbeField("sampling", event.target.value === "" ? undefined : event.target.valueAsNumber)} />
                <SelectField label="HTTP probe method" disabled={disabled} value={readString(probe?.http_method) || "HEAD"}
                  hint="Use HEAD for a smaller check. Choose GET if the endpoint requires it."
                  onChange={(event) => setProbeField("http_method", event.target.value)}>
                  <option value="HEAD">HEAD</option>
                  <option value="GET">GET</option>
                </SelectField>
              </> : (
                <label>
                  <input type="checkbox" checked={observer.enable_concurrency === true} disabled={disabled}
                    onChange={(event) => update(true, (draft) => { draft.enable_concurrency = event.target.checked; })} />
                  {" Check several outbounds at once"}
                </label>
              )}
            </div>
          </details>
          <p className="ui-field__hint routing-balancer-wide">
            {monitored.length ? "Monitored outbounds: " + monitored.join(", ") : "No VLESS outbound matches the probe prefixes."}
          </p>
          {validateRoutingProbe(config).map((issue) => <p key={issue.pointer} className="ui-field__hint routing-balancer-wide">{issue.message}</p>)}
        </div>
      )}
    </details>
  );
};

interface EditorProps {
  config: JsonObject;
  disabled: boolean;
  onChange: (next: JsonObject) => void;
}

export const RoutingBalancerEditor = ({ config, disabled, onChange }: EditorProps) => {
  const id = useId();
  const [editor, setEditor] = useState<{ index: number | null; draft: JsonObject } | null>(null);
  const [probeDraft, setProbeDraft] = useState<JsonObject | null | undefined>();
  const [prefixText, setPrefixText] = useState("");
  const [costText, setCostText] = useState("");
  const [error, setError] = useState("");
  const [membership, setMembership] = useState<"members" | "selector">("members");
  const groups = routingBalancers(config);
  const tags = vlessTags(config);
  const open = (index: number | null) => {
    const draft = index === null ? createRoutingBalancerDraft(config) : cloneProfileConfig(groups[index]);
    const ranking = asObject(draft.settings);
    if (ranking && Object.hasOwn(ranking, "maxRTT")) {
      ranking.max_rtt ??= ranking.maxRTT;
      delete ranking.maxRTT;
    }
    const prefixes = routingGroupList(draft.selector);
    setMembership(prefixes.length ? "selector" : "members");
    setPrefixText(prefixes.join(", "));
    setCostText(JSON.stringify(asObject(draft.settings)?.costs ?? [], null, 2));
    setError("");
    setProbeDraft(undefined);
    setEditor({ index, draft });
  };
  const draft = editor?.draft ?? {};
  const strategy = readString(draft.strategy) || "random";
  const description = STRATEGIES[strategy as keyof typeof STRATEGIES]?.[1];
  const measured = strategy === "least_ping" || strategy === "least_load";
  const probeConfig = probeDraft === undefined ? config : updateObservatory(config, probeDraft);
  const platform = currentPlatform();
  const updateDraft = (field: string, value: JsonObject[string]) => {
    setError("");
    setEditor((current) => current && { ...current, draft: { ...current.draft, [field]: value } });
  };
  const save = () => {
    if (!editor) return;
    const next = cloneProfileConfig(draft);
    if (membership === "selector") {
      delete next.members;
      next.selector = parseRuleListValue(prefixText);
    } else delete next.selector;
    if (!readString(next.fallback)) delete next.fallback;
    if (strategy === "least_load") {
      try {
        const costs: unknown = JSON.parse(costText);
        if (!Array.isArray(costs)) throw new Error();
        next.settings = { ...asObject(next.settings), costs };
      } catch {
        setError("Cost rules must be a JSON array.");
        return;
      }
    } else delete next.settings;
    const issues = validateRoutingBalancerDraft(probeConfig, next, editor.index);
    if (issues.length) {
      setError(issues[0].message);
      return;
    }
    onChange(saveRoutingBalancer(probeConfig, next, editor.index));
    setEditor(null);
  };
  const ranking = asObject(draft.settings) ?? {};
  const setRanking = (field: string, value: JsonObject[string]) =>
    updateDraft("settings", { ...ranking, [field]: value });

  return (
    <section className="routing-core-section" aria-labelledby={id}>
      <div className="routing-core-section__header">
        <div className="ui-panel__heading-with-help">
          <h3 id={id}>Outbound groups</h3>
          <ContextHelp label="Outbound groups">
            <p className="ui-field__hint">
              A group picks one VLESS outbound for each new connection. Assign it to a rule or use it for unmatched traffic.
              {" Use groups in Local proxy or System proxy mode."}
              {(platform === "macos" || platform === "linux") && " TUN mode also supports groups."}
            </p>
          </ContextHelp>
        </div>
        <Button size="sm" variant="secondary" disabled={disabled || tags.length === 0} onClick={() => open(null)}>
          Add outbound group
        </Button>
      </div>
      {groups.length === 0 ? <p className="ui-field__hint">Add VLESS outbounds to build a group.</p> : (
        <div className="routing-data-table-wrap" role="region" aria-label="Outbound group table" tabIndex={0}>
          <table className="ui-table routing-data-table">
            <caption className="ui-visually-hidden">Configured outbound groups</caption>
            <colgroup><col /><col /><col /><col className="routing-row-actions" /></colgroup>
            <thead><tr><th scope="col">Group</th><th scope="col">Strategy</th><th scope="col">Members</th><th scope="col" className="ui-cell-actions">Actions</th></tr></thead>
            <tbody>{groups.map((group, index) => {
              const tag = readString(group.tag);
              const used = routingGroupIsUsed(config, tag);
              const isFinal = routingFinalBalancer(config) === tag;
              const strategy = STRATEGIES[(readString(group.strategy) || "random") as keyof typeof STRATEGIES];
              return (
                <tr key={tag || index}>
                  <th scope="row"><TruncatedText text={tag} dir="ltr" /></th>
                  <td>{strategy?.[0] ?? "Unknown strategy"} {isFinal && <Badge tone="success">Final route</Badge>}</td>
                  <td><TruncatedText text={routingGroupMembers(config, group).join(", ")} dir="ltr" /></td>
                  <td className="ui-cell-actions">
                    <ActionPopover rowActions label={"Actions for group " + tag}>
                      <Button size="sm" icon={<Icon name="pencil" size={15} />} disabled={disabled} onClick={() => open(index)}>Edit group</Button>
                      <Button size="sm" icon={<Icon name="check" size={15} />} disabled={disabled || !tag || isFinal}
                        onClick={() => onChange(setRoutingFinalBalancer(config, tag))}>Use for unmatched traffic</Button>
                      <hr className="ui-action-popover__separator" role="separator" />
                      <Button size="sm" variant="danger" icon={<Icon name="trash" size={15} />} disabled={disabled || used}
                        title={used ? "Reassign routes using this group before removing it." : undefined}
                        onClick={() => onChange(removeRoutingBalancer(config, index))}>Remove group</Button>
                    </ActionPopover>
                  </td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      )}
      {(groups.length > 0 || asObject(asObject(config.route)?.observatory) !== null) && <ProbeSettings config={config} disabled={disabled} onChange={onChange} />}
      <Dialog open={editor !== null} title={editor?.index === null ? "Add outbound group" : "Edit outbound group"}
        onClose={() => setEditor(null)}
        footer={<DialogActions dismiss={
          <Button onClick={() => setEditor(null)}>Cancel</Button>
        } actions={
          <Button variant="primary" disabled={disabled} onClick={save}>Save group</Button>
        } />}
      >
        <div className="routing-core-grid">
          {error && <div className="routing-balancer-wide"><ErrorBanner message={error} /></div>}
          <TextField label="Group name" ltr hint="Use a unique name so you can find this group in the routing rules." value={readString(draft.tag)} onChange={(event) => updateDraft("tag", event.target.value)} />
          <SelectField label="Selection strategy" value={strategy} hint={description}
            onChange={(event) => updateDraft("strategy", event.target.value)}>
            {BALANCER_STRATEGIES.map((value) => <option key={value} value={value}>{STRATEGIES[value][0]}</option>)}
          </SelectField>
          <SelectField label="How to choose members" value={membership}
            hint="Choose specific outbounds, or match tag prefixes to include matching names automatically."
            onChange={(event) => setMembership(event.target.value === "selector" ? "selector" : "members")}>
            <option value="members">Choose outbounds</option>
            <option value="selector">Match tag prefixes</option>
          </SelectField>
          {membership === "members" ? (
            <fieldset>
              <legend><span className="ui-help-row">Group members
                <ContextHelp label="Group members"><span className="ui-field__hint">Round robin follows the order in which you check members.</span></ContextHelp>
              </span></legend>
              {[...new Set([...routingGroupList(draft.members), ...tags])].map((tag) => (
                <label key={tag} className="routing-core-field">
                  <input type="checkbox" checked={routingGroupList(draft.members).includes(tag)}
                    onChange={(event) => {
                      const members = routingGroupList(draft.members);
                      updateDraft("members", event.target.checked ? [...members, tag] : members.filter((member) => member !== tag));
                    }} /> <span dir="ltr">{tag}</span>
                </label>
              ))}
            </fieldset>
          ) : <TextField label="Outbound tag prefixes" ltr value={prefixText}
            hint="Enter comma-separated prefixes. One prefix can match several outbounds."
            onChange={(event) => setPrefixText(event.target.value)} />}
          <SelectField label="Backup outbound" value={readString(draft.fallback)}
            essentialHint hint="Use this outbound if the group cannot select a member. With no backup, the connection fails."
            onChange={(event) => updateDraft("fallback", event.target.value)}>
            <option value="">No backup</option>
            {[...new Set([...tags, readString(draft.fallback)])].filter(Boolean).map((tag) => <option key={tag} value={tag}>{tag}</option>)}
          </SelectField>
          {measured && <ProbeSettings config={probeConfig} disabled={disabled} required stable={strategy === "least_load"}
            onChange={(next) => {
              setError("");
              setProbeDraft(asObject(asObject(next.route)?.observatory));
            }} />}
          {strategy === "least_load" && (
            <details className="routing-balancer-wide">
              <summary>Ranking limits and costs</summary>
              <TextField label="Preferred member count" hint="How many stable outbounds to keep in the selection pool. Use 0 for automatic sizing." type="number" min={0} step={1} defaultValue={String(ranking.expected ?? 0)}
                onChange={(event) => setRanking("expected", event.target.valueAsNumber || 0)} />
              <TextField label="Maximum round-trip time" hint="Skip outbounds at or above this delay. Leave blank for no limit." ltr placeholder="1s" value={readString(ranking.max_rtt)}
                onChange={(event) => setRanking("max_rtt", event.target.value)} />
              <TextField label="Allowed failure fraction" hint="For example, 0.2 allows up to 20% failed checks. Use 0 to turn off this filter." type="number" min={0} max={1} step="any"
                defaultValue={String(ranking.tolerance ?? 0)}
                onChange={(event) => setRanking("tolerance", event.target.valueAsNumber || 0)} />
              <TextField label="Stability thresholds" ltr defaultValue={routingGroupList(ranking.baselines).join(", ")}
                hint="Comma-separated durations, for example 50ms, 150ms."
                onBlur={(event) => setRanking("baselines", parseRuleListValue(event.target.value))} />
              <TextAreaField label="Cost rules (JSON array)" hint='Example: [{"match":"metered","value":2}]. Higher values penalize a matching outbound.' ltr rows={3} value={costText}
                onChange={(event) => setCostText(event.target.value)} />
            </details>
          )}
        </div>
      </Dialog>
    </section>
  );
};
