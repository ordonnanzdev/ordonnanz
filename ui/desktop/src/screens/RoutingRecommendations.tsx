import { useEffect, useState } from "react";
import { Button, ContextHelp, Panel, SelectField } from "../components/ui";
import { useDesktopLayout } from "../desktopLayout";
import { connectionRecommendations, type ConnectionRecommendation } from "../connectionRecommendations";
import { networkApi } from "../daemonApi";
import { currentPlatform } from "../platform";
import { shouldPoll } from "../polling";
import type { JsonObject } from "../profileConfig";
import { addSuggestions, hasSuggestion, linuxRepositories, routingSuggestions } from "../routingRecommendations";

interface Props {
  config: JsonObject | null;
  busy: boolean;
  onChange: (config: JsonObject) => void;
}

export function RoutingRecommendations({ config, busy, onChange }: Props) {
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const platform = currentPlatform();
  const [repository, setRepository] = useState("");
  const [torrent, setTorrent] = useState<ConnectionRecommendation>();
  const [selected, setSelected] = useState<string[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    let alive = true;
    let pending = false;
    const refresh = async () => {
      if (pending || !shouldPoll()) return;
      pending = true;
      try {
        const snapshot = await networkApi.connections();
        if (!alive) return;
        const flows = [...snapshot.connections, ...(snapshot.recent ?? [])];
        const { verified } = connectionRecommendations(flows, platform, Math.floor(Date.now() / 1000));
        setTorrent(verified.find(entry => entry.service === "Torrent app traffic"));
      } catch {
        if (alive) setTorrent(undefined);
      } finally {
        pending = false;
      }
    };
    void refresh();
    const timer = setInterval(refresh, 15000);
    return () => { alive = false; clearInterval(timer); };
  }, [platform]);

  const options = routingSuggestions(platform, repository, torrent);
  const available = options.filter(item => !config || !hasSuggestion(config, item));
  const chosen = available.filter(item => selected.includes(JSON.stringify(item.rule)));
  const allSelected = available.length > 0 && chosen.length === available.length;
  const disabled = busy || !config;

  const add = () => {
    if (!config || !chosen.length) return;
    try {
      onChange(addSuggestions(config, chosen));
      setSelected([]);
      setError("");
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Check the routing document.");
    }
  };

  return (
    <Panel title="Recommendations"
      description={compact ? undefined : <span>GeoSite matches domains and GeoIP matches IP ranges. Apply downloads missing lists. Direct uses your regular connection.</span>}
      guidance={compact ? "GeoSite matches domains. GeoIP matches address ranges. Selected rules go into the draft. Validate and apply to load any missing lists." : undefined}>
      {platform === "linux" && (
        <SelectField label="Linux distribution" value={repository} onChange={event => setRepository(event.target.value)}>
          <option value="">Choose your distribution for package rules</option>
          {linuxRepositories.map(name => <option key={name} value={name}>{name.replace(" package updates", "")}</option>)}
        </SelectField>
      )}
      <div className="routing-suggestions">
        {options.map(item => {
          const key = JSON.stringify(item.rule);
          const included = !available.includes(item);
          const direct = item.rule.outbound === "direct";
          const targets = item.rule.geosite ?? item.rule.geoip ?? item.rule.domain_suffix ?? item.rule.domain ?? item.rule.ip_cidr;
          const catalog = item.rule.geosite ? "GeoSite" : item.rule.geoip ? "GeoIP" : null;
          const ruleDetails = <>
            <p>{catalog ? "Rule sets" : item.rule.domain_suffix ? "Domains and subdomains" : "Exact destinations"} · {item.rule.network?.toUpperCase() ?? "TCP and UDP"}</p>
            <code>{targets?.join(", ")}</code>
          </>;
          return (
            <div className="routing-suggestion" key={key}>
              <label>
                <input type="checkbox" checked={included || selected.includes(key)} disabled={disabled || included}
                  onChange={event => setSelected(event.target.checked ? [...selected, key] : selected.filter(id => id !== key))} />
                <strong>{item.title}</strong>
                <span className="routing-suggestion-action" data-action={direct ? "direct" : "block"}>
                  {!compact && catalog && <span className="routing-suggestion-source">{catalog} · </span>}
                  {direct ? "Direct" : "Block"}
                </span>
              </label>
              {compact ? <ContextHelp label={item.title}>
                <p>{included ? "In document. " : ""}{item.hint}</p>
                {ruleDetails}
              </ContextHelp> : <details>
                <summary>{included ? "In document · " : ""}{item.hint}</summary>
                {ruleDetails}
              </details>}
            </div>
          );
        })}
      </div>
      {!compact && !torrent && <p className="ui-field__hint">Individual torrent IPs appear after a recent two-way Direct exchange. Some VPN servers restrict torrents.</p>}
      {(!compact || !config) && <p className="ui-field__hint">
        {config ? "Select all includes Direct and Block rules. Review rule order, validate the draft and choose Apply to activate changes."
          : "Open or create a valid routing document below to add rules."}
      </p>}
      {compact && options.some(({ rule }) => rule.outbound === "direct") && (
        <p className="ui-field__hint">Direct rules bypass the VPN.</p>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="routing-suggestion-actions">
        <Button size="sm" disabled={disabled || !available.length}
          onClick={() => setSelected(allSelected ? [] : available.map(item => JSON.stringify(item.rule)))}>
          {allSelected ? "Clear selection" : "Select all"}
        </Button>
        <Button size="sm" variant="primary" disabled={disabled || !chosen.length} onClick={add}>
          Add to draft ({chosen.length})
        </Button>
      </div>
    </Panel>
  );
}
