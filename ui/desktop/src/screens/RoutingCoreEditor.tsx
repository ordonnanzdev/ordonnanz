import { notify } from "../notifications";
import { useId, useState } from "react";
import {
  FlowCanvas,
  type FlowCanvasEdge,
  type FlowCanvasNode,
  type FlowCanvasState,
} from "../components/FlowCanvas";
import { ContextHelp, Badge, Button, Dialog, DialogActions, SelectField } from "../components/ui";
import { ActionPopover } from "../components/ActionPopover";
import { Icon } from "../components/Icon";
import { TruncatedText } from "../components/TruncatedText";
import { useDesktopLayout } from "../desktopLayout";
import {
  outboundTagOptions,
  readString,
  withCurrentOption,
  type JsonObject,
  type ProfileFieldOption,
} from "../profileConfig";
import { validateRoutingConfigDraft } from "../routingFieldHints";
import {
  ROUTING_RULE_LIST_FIELDS,
  addOptimizerDirectRules,
  addRoutingRule,
  createEmptyRoutingConfig,
  moveRoutingRule,
  removeRoutingRule,
  resetRoutingToDefault,
  routingBalancers,
  routingFinalBalancer,
  routingFinalTarget,
  routingOutbounds,
  routingProxyHealth,
  routingRules,
  routingRuleTarget,
  setRoutingFinal,
  setRoutingFinalBalancer,
  setRoutingRuleBalancer,
  setRoutingRuleOutbound,
  updateRoutingRuleField,
  type OptimizerDirectDomain,
} from "../routingConfig";
import { RULE_FIELD_COPY, RoutingProtocolField, RoutingTokenField } from "./routingFieldControls";
import { RoutingOutboundDialog } from "./RoutingOutboundDialog";
import { RoutingOutboundsTable } from "./RoutingOutboundsTable";
import { RoutingBalancerEditor } from "./RoutingBalancerEditor";

const previewState = (present: boolean): FlowCanvasState => (present ? "configured" : "inactive");

const uniqueOptions = (options: ProfileFieldOption[]): ProfileFieldOption[] => {
  const seen = new Set<string>();
  return options.filter((option) => {
    if (seen.has(option.value)) return false;
    seen.add(option.value);
    return true;
  });
};

const targetValue = (kind: "outbound" | "group", tag: string) => kind + ":" + tag;

const targetOptions = (config: JsonObject, current: string, currentGroup: boolean, emptyLabel: string) => {
  const outboundOptions = withCurrentOption(uniqueOptions(outboundTagOptions(config)), currentGroup ? "" : current);
  const groupOptions = withCurrentOption(
    routingBalancers(config).map((group) => ({ value: readString(group.tag), label: readString(group.tag) })).filter(({ value }) => value),
    currentGroup ? current : "",
  ).filter(({ value }) => value);
  return (
    <>
      <option value={targetValue("outbound", "")}>{emptyLabel}</option>
      <optgroup label="Outbounds">
        {outboundOptions.filter(({ value }) => value).map(({ label, value }) =>
          <option key={value} value={targetValue("outbound", value)}>{label}</option>)}
      </optgroup>
      {groupOptions.length > 0 && (
        <optgroup label="Outbound groups">
          {groupOptions.map(({ label, value }) =>
            <option key={value} value={targetValue("group", value)}>{label}</option>)}
        </optgroup>
      )}
    </>
  );
};

export const buildRoutingCoreFlowPreview = (
  config: JsonObject,
  dirty: boolean,
  compact = false,
): { nodes: FlowCanvasNode[]; edges: FlowCanvasEdge[] } => {
  const rules = routingRules(config);
  const outbounds = routingOutbounds(config);
  const final = routingFinalTarget(config) || "direct";
  const stateLabel = dirty ? "draft" : "applied";
  const directCount = rules.filter((rule) => readString(rule.outbound) === "direct").length;
  const blockCount = rules.filter((rule) => readString(rule.outbound) === "reject").length;
  const customCount = rules.filter((rule) => {
    const tag = routingRuleTarget(rule);
    return tag !== "" && tag !== "direct" && tag !== "reject";
  }).length;
  const customTags = outbounds
    .map((outbound) => readString(outbound.tag))
    .filter((tag) => tag && tag !== "direct" && tag !== "reject");
  const directState = previewState(
    directCount > 0 || final === "direct",
  );
  const hasProxyTarget = customCount > 0 || customTags.includes(final) || Boolean(routingFinalBalancer(config));
  const proxyState = previewState(hasProxyTarget);
  const blockState = previewState(blockCount > 0 || final === "reject");
  const ruleChips = rules.slice(0, 8).map((rule, index) => {
    const tag = routingRuleTarget(rule) || "metadata only";
    return {
      label: "#" + String(index + 1) + " → " + tag,
      state: tag === "direct" ? "active" : tag === "reject" ? "danger" : "configured",
    } as const;
  });
  const nodes: FlowCanvasNode[] = [
    {
      id: "apps",
      eyebrow: "Source",
      title: "Device & apps",
      subtitle: "All captured client traffic",
      details: ["Routing document defines where flows go", "Connect a profile on Connection"],
      x: 20,
      y: 170,
      width: 180,
      height: 170,
      state: "configured",
      stateLabel,
    },
    {
      id: "routing_core",
      eyebrow: "Decision",
      title: "Routing Core",
      subtitle: rules.length + " rule(s) · final: " + final,
      details: [
        outbounds.length + " outbound(s) defined",
        "First matching rule wins",
        "Final fallback: " + final,
      ],
      chips: ruleChips,
      x: 260,
      y: 100,
      width: 250,
      height: 310,
      state: "configured",
      stateLabel,
    },
    {
      id: "direct",
      eyebrow: "Outcome",
      title: "Direct / bypass",
      subtitle: directCount + " direct rule(s)",
      details: [final === "direct" ? "Final fallback goes direct" : "Final fallback does not go direct"],
      x: 600,
      y: 20,
      width: 260,
      height: 140,
      state: directState,
      stateLabel: previewState(directCount > 0 || final === "direct"),
    },
    {
      id: "proxy",
      eyebrow: "Outcome",
      title: "Proxy outbounds",
      subtitle: customCount + " rule(s) target a custom outbound",
      details: [
        customTags.length > 0 ? "Outbounds: " + customTags.slice(0, 4).join(", ") : "No custom outbound defined",
        final !== "direct" && final !== "reject" ? "Final fallback: " + final : "Final fallback is not a custom outbound",
      ],
      x: 600,
      y: 190,
      width: 260,
      height: 140,
      state: proxyState,
      stateLabel: proxyState,
    },
    {
      id: "blocked",
      eyebrow: "Outcome",
      title: "Blocked / reject",
      subtitle: blockCount + " reject rule(s)",
      details: [final === "reject" ? "Final fallback rejects traffic" : "Rejected flows forward zero bytes"],
      x: 600,
      y: 360,
      width: 260,
      height: 140,
      state: blockState,
      stateLabel: previewState(blockCount > 0 || final === "reject"),
    },
  ];
  const edges: FlowCanvasEdge[] = [
    { id: "apps-core", from: "apps", to: "routing_core", label: "rules", state: "configured" },
    { id: "core-direct", from: "routing_core", to: "direct", label: "direct", state: directState },
    { id: "core-proxy", from: "routing_core", to: "proxy", label: "proxy", state: proxyState },
    { id: "core-block", from: "routing_core", to: "blocked", label: "reject", state: blockState },
  ];
  if (!compact) return { nodes, edges };
  const boxes: Record<string, Pick<FlowCanvasNode, "y" | "height">> = {
    apps: { y: 120, height: 84 },
    routing_core: { y: 112, height: 100 },
    direct: { y: 12, height: 88 },
    proxy: { y: 118, height: 88 },
    blocked: { y: 224, height: 88 },
  };
  return { nodes: nodes.map((node) => ({ ...node, ...boxes[node.id] })), edges };
};

const RuleFields = ({
  config,
  rule,
  index,
  disabled,
  baseId,
  onChange,
}: {
  config: JsonObject;
  rule: JsonObject;
  index: number;
  disabled: boolean;
  baseId: string;
  onChange: (next: JsonObject) => void;
}) => {
  const outbound = routingRuleTarget(rule);
  const group = Boolean(readString(rule.balancer));
  const fieldId = (key: string) => baseId + "-rule-" + index + "-" + key;
  return (
    <>
      <div className="routing-core-grid">
        <div className="ui-field routing-core-field">
          <label className="ui-field__label" htmlFor={fieldId("outbound")}>Outbound</label>
          <select
            id={fieldId("outbound")}
            className="ui-input ui-select"
            value={targetValue(group ? "group" : "outbound", outbound)}
            disabled={disabled}
            aria-describedby={fieldId("outbound") + "-hint"}
            onChange={(event) => {
              const value = event.target.value;
              if (value.startsWith("group:")) onChange(setRoutingRuleBalancer(config, index, value.slice(6)));
              else onChange(setRoutingRuleOutbound(config, index, value.slice(9)));
            }}
          >
            {targetOptions(config, outbound, group, "No outbound (metadata only)")}
          </select>
          <p id={fieldId("outbound") + "-hint"} className="ui-field__hint">
            Pick one outbound or let a group choose an outbound for each connection.
          </p>
        </div>
        <SelectField
          label="Network"
          value={rule.network === "tcp" || rule.network === "udp" ? rule.network : ""}
          disabled={disabled}
          hint="Transport this rule applies to. Any matches both TCP and UDP."
          onChange={(event) => onChange(updateRoutingRuleField(config, index, "network", event.target.value))}
        >
          <option value="">Any network</option>
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
        </SelectField>
        {ROUTING_RULE_LIST_FIELDS.filter((key) => !["domain_keyword", "domain_regex", "process_name"].includes(key)).map((key) => (
          <RoutingTokenField
            key={key}
            idBase={fieldId(key)}
            field={key}
            label={RULE_FIELD_COPY[key].label}
            hint={RULE_FIELD_COPY[key].hint}
            config={config}
            rule={rule}
            disabled={disabled}
            onCommit={(values) => onChange(updateRoutingRuleField(config, index, key, values.join(", ")))}
          />
        ))}
      </div>
      <details className="routing-core-rule__more">
        <summary>More matchers (keywords, regex, process, protocol)</summary>
        <div className="routing-core-grid">
          {ROUTING_RULE_LIST_FIELDS.filter((key) => ["domain_keyword", "domain_regex", "process_name"].includes(key)).map((key) => (
            <RoutingTokenField
              key={key}
              idBase={fieldId(key)}
              field={key}
              label={RULE_FIELD_COPY[key].label}
              hint={RULE_FIELD_COPY[key].hint}
              config={config}
              rule={rule}
              disabled={disabled}
              onCommit={(values) => onChange(updateRoutingRuleField(config, index, key, values.join(", ")))}
            />
          ))}
          <RoutingProtocolField
            value={readString(rule.protocol)}
            disabled={disabled}
            onCommit={(value) => onChange(updateRoutingRuleField(config, index, "protocol", value))}
          />
        </div>
      </details>
    </>
  );
};

export interface RoutingCoreVisualEditorProps {
  config: JsonObject;
  dirty: boolean;
  disabled?: boolean;
  optimizerDirectDomains?: readonly OptimizerDirectDomain[];
  loadOptimizerDirectDomains?: () => Promise<readonly OptimizerDirectDomain[]>;
  onChange: (next: JsonObject) => void;
  onOpenConnection?: () => void;
  onOpenDns?: () => void;
}

export const RoutingCoreVisualEditor = ({
  config,
  dirty,
  disabled = false,
  optimizerDirectDomains = [],
  loadOptimizerDirectDomains,
  onChange,
  onOpenConnection,
  onOpenDns,
}: RoutingCoreVisualEditorProps) => {
  const baseId = useId();
  const outbounds = routingOutbounds(config);
  const rules = routingRules(config);
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const preview = buildRoutingCoreFlowPreview(config, dirty, compact);
  const final = routingFinalTarget(config);
  const finalGroup = Boolean(routingFinalBalancer(config));
  const draftIssues = validateRoutingConfigDraft(config);
  const proxyHealth = routingProxyHealth(config);
  const [outboundDialogOpen, setOutboundDialogOpen] = useState(false);
  const [outboundDialogIndex, setOutboundDialogIndex] = useState<number | null>(null);
  const [confirmFullReset, setConfirmFullReset] = useState(false);
  const [ruleEditor, setRuleEditor] = useState<{ index: number; isNew: boolean; original: JsonObject; draft: JsonObject } | null>(null);
  const [finalDraft, setFinalDraft] = useState<string | null>(null);
  const editedRule = ruleEditor && routingRules(ruleEditor.draft)[ruleEditor.index];
  const ruleChangedElsewhere = ruleEditor !== null && ruleEditor.original !== config;
  const openAddRule = (target?: "direct" | "reject") => {
    const next = addRoutingRule(config);
    setRuleEditor({ index: rules.length, isNew: true, original: config,
      draft: target ? setRoutingRuleOutbound(next, rules.length, target) : next });
  };
  const openEditRule = (index: number) => setRuleEditor({ index, isNew: false, original: config, draft: config });
  const openFinalFallback = () => setFinalDraft(targetValue(finalGroup ? "group" : "outbound", final));
  const showSection = (section: "outbounds" | "rules") => {
    const element = document.getElementById(baseId + "-" + section);
    element?.scrollIntoView({ block: "start" });
    element?.focus({ preventScroll: true });
  };
  const openAddOutbound = () => {
    setOutboundDialogIndex(null);
    setOutboundDialogOpen(true);
  };
  const openEditOutbound = (index: number) => {
    setOutboundDialogIndex(index);
    setOutboundDialogOpen(true);
  };
  const applyDefaultReset = async () => {
    const domains = loadOptimizerDirectDomains ? await loadOptimizerDirectDomains() : optimizerDirectDomains;
    onChange(resetRoutingToDefault(config, domains));
    notify(
      "Default reset updated the draft: a proxy outbound is now the final fallback; existing outbounds, custom rules, bypass rules and Optimizer direct domains were kept. Press Apply to activate.",
    );
  };
  const applyFullReset = async () => {
    setConfirmFullReset(false);
    const domains = loadOptimizerDirectDomains ? await loadOptimizerDirectDomains() : optimizerDirectDomains;
    onChange(addOptimizerDirectRules(createEmptyRoutingConfig(), domains));
    notify(
      "Full reset replaced the routing document with an empty default; all custom outbounds, rules and bypass rules were removed and separately saved Optimizer direct domains were added back. Press Apply to activate.",
    );
  };
  const optimizerDomainLabel = optimizerDirectDomains
    .map((domain) => domain.host + (domain.subdomains ? " + *." + domain.host : ""))
    .join(", ");
  const warningTitle =
    !proxyHealth.hasProxyOutbound && proxyHealth.finalIsDirect
      ? "No proxy outbound and the final fallback is direct"
      : !proxyHealth.hasProxyOutbound
        ? "No proxy outbound is defined"
        : "The final fallback is direct";
  const warningBody =
    !proxyHealth.hasProxyOutbound && proxyHealth.finalIsDirect
      ? "Traffic is not sent through a proxy: no proxy outbound exists and unmatched traffic leaves directly outside the tunnel."
      : !proxyHealth.hasProxyOutbound
        ? "Only the built-in direct/reject paths exist, so traffic cannot use a proxy path until you add a proxy outbound."
        : "Unmatched traffic bypasses the tunnel because the final fallback is direct. Choose a proxy outbound as the fallback or use Reset to default.";
  return (
    <div className="routing-core-editor">
      {!compact && (
        <p className="ui-field__hint">
          Visual editor edits the same routing document as Advanced JSON. Rules run top to bottom;
          the first match wins. Outbounds here are named egress targets for rules. With no outbounds
          defined, unmatched traffic uses the final fallback (direct by default) — nothing is created
          automatically. Create the connectable server profile in Profiles and connect it from
          Connection.
        </p>
      )}
      {optimizerDirectDomains.length > 0 && (
        <div className="routing-core-warning" role="note" aria-label="Optimizer direct domains">
          <div className="routing-core-warning__text">
            <div className="routing-core-warning__heading">
              <Badge tone="accent">Optimizer</Badge>
              <strong>Optimizer controls direct routing for <bdi>{optimizerDomainLabel}</bdi></strong>
            </div>
            <p>{compact
              ? "Removed or changed rules here are restored automatically. Remove the domain in Optimizer → Service routes to return it to normal routing."
              : "These saved domains stay direct and are restored automatically if their rules are removed or changed in Routing Core. To return a domain to its normal route, remove or disable its direct domain rule in Optimizer → Service routes."}</p>
          </div>
        </div>
      )}
      {proxyHealth.needsAttention && (
        <div className="routing-core-warning" role="status" aria-live="polite">
          <div className="routing-core-warning__text">
            <div className="routing-core-warning__heading">
              <Badge tone="warning">Warning</Badge>
              <strong>{warningTitle}</strong>
            </div>
            <p>{compact
              ? proxyHealth.finalIsDirect ? "Unmatched traffic leaves outside the VPN." : "Traffic cannot use a proxy until you add a proxy outbound."
              : warningBody}</p>
            {!compact && <p className="ui-field__hint">
              Reset to default keeps your outbounds and rules (including bypass rules such as
              Bypass Iran); Full reset deletes custom configuration.
            </p>}
          </div>
          <div className="routing-core-warning__actions">
            <Button size="sm" variant="primary" disabled={disabled} onClick={() => void applyDefaultReset()}>
              Reset to default
            </Button>
            {!compact && <Button
              size="sm"
              variant="secondary"
              disabled={disabled}
              onClick={() => setConfirmFullReset(true)}
            >
              Full reset…
            </Button>}
          </div>
        </div>
      )}
      <div className="routing-editor-workbench">
      <section className="routing-core-flow" aria-label="Routing flow preview">
        <div className="routing-core-section__header">
          <div className="ui-panel__heading-with-help">
            <h3>Routing flow preview</h3>
            <ContextHelp label="Routing flow preview">
              <p className="ui-field__hint">
                Select a step to inspect its details and actions. This preview shows the routing document.
              </p>
            </ContextHelp>
          </div>
          <Badge tone={dirty ? "warning" : "success"}>{dirty ? "Unsaved draft" : "Applied document"}</Badge>
        </div>
        <FlowCanvas
          nodes={preview.nodes}
          edges={preview.edges}
          ariaLabel="Routing Core flow preview"
          width={900}
          height={compact ? 324 : 530}
          nodeActions={({ id }) => {
            switch (id) {
            case "apps":
              return onOpenConnection && <Button size="sm" onClick={onOpenConnection}>Open Connection</Button>;
            case "routing_core":
              return <>
                <Button size="sm" disabled={disabled} onClick={() => openAddRule()}>Add rule</Button>
                <Button size="sm" disabled={disabled} onClick={openFinalFallback}>Edit final fallback</Button>
              </>;
            case "direct":
              return <>
                <Button size="sm" disabled={disabled} onClick={() => openAddRule("direct")}>Add direct rule</Button>
                {onOpenDns && <Button size="sm" onClick={onOpenDns}>Open DNS</Button>}
              </>;
            case "proxy":
              return <>
                <Button size="sm" disabled={disabled} onClick={openAddOutbound}>Add outbound</Button>
                <Button size="sm" onClick={() => showSection("outbounds")}>View outbounds</Button>
              </>;
            case "blocked":
              return <>
                <Button size="sm" disabled={disabled} onClick={() => openAddRule("reject")}>Add reject rule</Button>
                <Button size="sm" onClick={() => showSection("rules")}>View routing rules</Button>
              </>;
            }
          }}
        />
      </section>
      <div className="routing-editor-stack">
      <section className="routing-core-section" id={baseId + "-outbounds"} tabIndex={-1}
        aria-labelledby={baseId + "-outbounds-title"}>
        <div className="routing-core-section__header">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-outbounds-title"}>Outbounds</h3>
            <ContextHelp label="Outbounds">
              <p className="ui-field__hint">
                Named paths rules can select. direct and reject are built-in tags and do not need an
                entry here. With no outbound defined, no proxy path is created automatically:
                unmatched traffic follows the final fallback (direct by default).
              </p>
            </ContextHelp>
          </div>
          <Button
            size="sm"
            variant="secondary"
            disabled={disabled}
            onClick={openAddOutbound}
          >
            Add outbound
          </Button>
        </div>
        {outbounds.length === 0 ? (
          <div className="routing-core-empty routing-outbounds-empty">
            <strong>No outbounds defined yet.</strong>
            {!compact && <p className="ui-field__hint">
              Nothing connects to a proxy automatically. Add an outbound to configure where a
              named proxy path connects, choose its traffic rule or final fallback, then test it
              live before applying.
            </p>}
            <Button size="sm" variant="secondary" disabled={disabled} onClick={openAddOutbound}>
              Configure the first outbound
            </Button>
          </div>
        ) : (
          <RoutingOutboundsTable
            config={config}
            disabled={disabled}
            onEdit={openEditOutbound}
            onChange={onChange}
          />
        )}
      </section>
      <RoutingBalancerEditor config={config} disabled={disabled} onChange={onChange} />
      <section className="routing-core-section" id={baseId + "-rules"} tabIndex={-1}
        aria-labelledby={baseId + "-rules-title"}>
        <div className="routing-core-section__header">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-rules-title"}>Routing rules</h3>
            <ContextHelp label="Routing rules">
              <p className="ui-field__hint">First matching rule wins. Use a rule’s actions to edit, reorder or remove it.</p>
            </ContextHelp>
          </div>
          <Button
            size="sm"
            variant="secondary"
            disabled={disabled}
            onClick={() => openAddRule()}
          >
            Add rule
          </Button>
        </div>
        {rules.length === 0 ? (
          <p className="ui-field__hint routing-core-empty">
            No routing rules yet. All unmatched traffic uses the final fallback below.
          </p>
        ) : (
          <div className="routing-data-table-wrap" role="region" aria-label="Routing rule table" tabIndex={0}>
            <table className="ui-table routing-data-table">
              <caption className="ui-visually-hidden">Routing rules in evaluation order</caption>
              <colgroup><col className="routing-rule-number" /><col /><col /><col className="routing-row-actions" /></colgroup>
              <thead><tr><th scope="col">Rule</th><th scope="col">Match</th><th scope="col">Path</th><th scope="col" className="ui-cell-actions">Actions</th></tr></thead>
              <tbody>{rules.map((rule, index) => {
                const match = [...ROUTING_RULE_LIST_FIELDS, "network", "protocol"]
                  .flatMap((key) => {
                    const value = rule[key];
                    if (Array.isArray(value) && value.length) return [`${key}: ${value.join(", ")}`];
                    return typeof value === "string" && value ? [`${key}: ${value}`] : [];
                  }).join(" · ");
                return (
                  <tr key={index}>
                    <th scope="row">#{index + 1}</th>
                    <td>{match ? <TruncatedText text={match} /> : <Badge tone="warning">Matches everything</Badge>}</td>
                    <td><TruncatedText dir="ltr" text={routingRuleTarget(rule) || "Metadata only"} /></td>
                    <td className="ui-cell-actions">
                      <ActionPopover rowActions label={`Actions for rule ${index + 1}`}>
                        <Button size="sm" icon={<Icon name="pencil" size={15} />} disabled={disabled} onClick={() => openEditRule(index)}>Edit rule</Button>
                        <Button size="sm" disabled={disabled || index === 0}
                          onClick={() => onChange(moveRoutingRule(config, index, -1))}>Move up</Button>
                        <Button size="sm" disabled={disabled || index === rules.length - 1}
                          onClick={() => onChange(moveRoutingRule(config, index, 1))}>Move down</Button>
                        <hr className="ui-action-popover__separator" role="separator" />
                        <Button size="sm" variant="danger" icon={<Icon name="trash" size={15} />} disabled={disabled}
                          onClick={() => onChange(removeRoutingRule(config, index))}>Remove rule</Button>
                      </ActionPopover>
                    </td>
                  </tr>
                );
              })}</tbody>
            </table>
          </div>
        )}
      </section>
      <section className="routing-core-section" aria-labelledby={baseId + "-final-title"}>
        <div className="routing-core-section__header">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-final-title"}>Final fallback</h3>
            <ContextHelp label="Final fallback">
              <p className="ui-field__hint">
                Used when no routing rule matches. direct leaves traffic outside the tunnel; reject
                drops it. A group distributes new connections among its outbounds.
              </p>
            </ContextHelp>
          </div>
        </div>
        <div className="routing-core-final">
          <p className="ui-field__hint" dir="ltr">
            Current final: <strong>{final || "Default (direct)"}</strong>
          </p>
          <Button size="sm" disabled={disabled} onClick={openFinalFallback}>Edit final fallback</Button>
        </div>
      </section>
      </div>
      </div>
      <div className="routing-core-footer-grid">
      <section className="routing-core-section" aria-labelledby={baseId + "-reset-title"}>
        <div className="routing-core-section__header">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-reset-title"}>Reset routing</h3>
            <ContextHelp label="Reset routing">
              <p className="ui-field__hint">{compact
                ? "Reset changes in the toolbar discards unsaved edits. Reset to default keeps your rules and sets a proxy fallback. Full reset removes all custom routing. Apply the draft to activate either reset."
                : <>Reset changes in the toolbar only discards unsaved edits back to the applied
                  document. These two resets change the routing document itself:</>}</p>
            </ContextHelp>
          </div>
        </div>
        <div className="routing-reset-options">
          <article className="routing-reset-option">
            <div>
              <strong>Reset to default</strong>
              <p className="ui-field__hint">{compact ? "Keeps rules, adds Optimizer direct domains and sets a proxy fallback." : <>
                Keeps existing outbounds, custom rules and bypass rules (for example Bypass Iran).
                Reads saved Optimizer direct domains and adds them as direct rules.
                Adds or selects a proxy outbound, repairs rules that reference a missing outbound
                and makes that proxy the final fallback so unmatched traffic is proxied.
              </>}</p>
            </div>
            <Button size="sm" variant="secondary" disabled={disabled} onClick={() => void applyDefaultReset()}>
              Reset to default
            </Button>
          </article>
          <article className="routing-reset-option routing-reset-option--danger">
            <div>
              <strong>Full reset</strong>
              <p className="ui-field__hint">{compact ? "Deletes custom routing and re-adds Optimizer direct domains." : <>
                Rewrites the entire routing document to an empty default. Every custom outbound,
                routing rule and bypass rule is deleted. Separately saved Optimizer direct domains
                are added back. Use this only when you want to start over.
              </>}</p>
            </div>
            <Button
              size="sm"
              variant="danger"
              disabled={disabled}
              onClick={() => setConfirmFullReset(true)}
            >
              Full reset…
            </Button>
          </article>
        </div>
      </section>
      <section className="routing-core-section" aria-labelledby={baseId + "-checks-title"}>
        <div className="routing-core-section__header">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-checks-title"}>Document syntax checks</h3>
            <ContextHelp label="Document syntax checks">
              <p className="ui-field__hint">
                Local checks update as you edit. Use Validate route for the daemon checker before applying.
              </p>
            </ContextHelp>
          </div>
          <Badge tone={draftIssues.length === 0 ? "success" : "warning"}>
            {draftIssues.length === 0 ? "clean" : String(draftIssues.length) + " issue(s)"}
          </Badge>
        </div>
        {draftIssues.length === 0 ? (
          !compact && <p className="routing-core-clean" role="status">No local syntax issues found.</p>
        ) : (
          <ul className="routing-diagnostics" aria-label="Routing syntax checks">
            {draftIssues.map((issue, index) => (
              <li key={issue.pointer + "-" + String(index)}>
                <Badge tone={issue.severity === "error" ? "danger" : "warning"}>
                  {issue.severity}
                </Badge>
                <span className="ui-code" dir="ltr">{issue.pointer}</span>
                <span>{issue.message}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
      </div>
      <RoutingOutboundDialog
        open={outboundDialogOpen}
        config={config}
        index={outboundDialogIndex}
        onClose={() => setOutboundDialogOpen(false)}
        onSave={onChange}
      />
      <Dialog open={ruleEditor !== null} title={ruleEditor?.isNew ? "Add routing rule" : `Edit rule #${(ruleEditor?.index ?? 0) + 1}`}
        size="wide" onClose={() => setRuleEditor(null)}
        footer={<DialogActions dismiss={<Button onClick={() => setRuleEditor(null)}>Cancel</Button>}
          actions={<Button variant="primary" disabled={disabled || !editedRule || ruleChangedElsewhere} onClick={() => {
            if (!ruleEditor || ruleChangedElsewhere) return;
            onChange(ruleEditor.draft);
            setRuleEditor(null);
          }}>{ruleEditor?.isNew ? "Add rule" : "Save rule"}</Button>} />}>
        {ruleChangedElsewhere && <p role="status">Routing changed while this dialog was open. Reopen the rule to edit the current version.</p>}
        <p className="ui-field__hint">A rule without any matchers applies to every flow. Save the rule to update the draft, then apply the routing document when ready.</p>
        {ruleEditor && editedRule && <RuleFields config={ruleEditor.draft} rule={editedRule}
          index={ruleEditor.index} disabled={disabled || ruleChangedElsewhere} baseId={baseId}
          onChange={(draft) => setRuleEditor((current) => current && { ...current, draft })} />}
      </Dialog>
      <Dialog open={finalDraft !== null} title="Edit final fallback" onClose={() => setFinalDraft(null)}
        footer={<DialogActions dismiss={<Button onClick={() => setFinalDraft(null)}>Cancel</Button>}
          actions={<Button variant="primary" disabled={disabled} onClick={() => {
            if (finalDraft === null) return;
            const tag = finalDraft.slice(finalDraft.indexOf(":") + 1);
            onChange(finalDraft.startsWith("group:") ? setRoutingFinalBalancer(config, tag) : setRoutingFinal(config, tag));
            setFinalDraft(null);
          }}>Save fallback</Button>} />}>
        <SelectField label="Final outbound" value={finalDraft ?? ""} disabled={disabled}
          hint="Choose the path for unmatched traffic." onChange={(event) => setFinalDraft(event.target.value)}>
          {targetOptions(config, final, finalGroup, "Default (direct)")}
        </SelectField>
      </Dialog>
      <Dialog
        open={confirmFullReset}
        title="Full reset routing document?"
        onClose={() => setConfirmFullReset(false)}
        footer={<DialogActions dismiss={
          <Button onClick={() => setConfirmFullReset(false)}>Cancel</Button>
        } actions={
          <Button variant="danger" onClick={() => void applyFullReset()}>Full reset</Button>
        } />}
      >
        <p>
          This rewrites the whole routing document to an empty default. Every custom outbound,
          routing rule and bypass rule (including Bypass Iran rules if present) is deleted.
          Separately saved Optimizer direct domains are added back as direct rules.
        </p>
        <p className="ui-field__hint">
          Nothing is applied until you press Apply; until then the toolbar Reset changes can still
          restore the last applied document. Use Reset to default instead to keep your rules and
          bypass lists while making a proxy outbound the final fallback.
        </p>
      </Dialog>
    </div>
  );
};
