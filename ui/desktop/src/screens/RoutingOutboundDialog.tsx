import { clearOutboundTest, outboundTestKey, runOutboundTest, useOutboundTests } from "../outboundTests";
import { outboundLacksHybrid, profilePolicy, SECURITY_TIPS, SecurityTip } from "../postQuantum";
import { useEffect, useId, useState, type ReactNode } from "react";
import { SecretInput } from "../components/SecretInput";
import {
  ContextHelp,
  Badge,
  Button,
  Dialog,
  DialogActions,
  ErrorBanner,
  SelectField,
  Switch,
  TextAreaField,
  StatusBadge,
} from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { statusApi, type DiagnosticView } from "../daemonApi";
import {
  OUTBOUND_KIND_OPTIONS,
  cloneProfileConfig,
  outboundBaseFields,
  outboundTagOptions,
  protocolFields,
  readOutboundFieldValue,
  readString,
  setOutboundKind,
  tlsFields,
  tlsModeOf,
  transportFields,
  transportKindOf,
  updateOutboundFieldValue,
  withCurrentOption,
  type JsonObject,
  type ProfileFieldMeta,
} from "../profileConfig";
import {
  ROUTING_OUTBOUND_RULE_FIELDS,
  createRoutingOutboundDraft,
  parseRuleListValue,
  routingFinalTarget,
  routingOutboundRuleHasMatchers,
  routingOutbounds,
  routingOutboundUsage,
  saveRoutingOutbound,
  validateRoutingOutboundTag,
  type RoutingOutboundRuleInput,
} from "../routingConfig";
import { validateRoutingFieldToken } from "../routingFieldHints";
import { RULE_FIELD_COPY } from "./routingFieldControls";
import { describeFailure } from "./SettingsScreen";

type RuleTextField = (typeof ROUTING_OUTBOUND_RULE_FIELDS)[number];

const EMPTY_RULE_VALUES: Record<RuleTextField, string> = {
  domain: "",
  domain_suffix: "",
  ip_cidr: "",
  geoip: "",
  geosite: "",
};

interface OutboundDraftErrors {
  tag?: string;
  server?: string;
  server_port?: string;
  rule?: string;
  ruleFields?: Partial<Record<RuleTextField, string>>;
}

export interface RoutingOutboundDialogProps {
  open: boolean;
  config: JsonObject;
  /** Existing outbound index to edit, or `null` when adding a new outbound. */
  index: number | null;
  onClose: () => void;
  onSave: (next: JsonObject) => void;
}

const outboundKindLabel = (kind: string): string =>
  OUTBOUND_KIND_OPTIONS.find((option) => option.value === kind)?.label ?? (kind || "Outbound");

const tlsLabel = (outbound: JsonObject): string =>
  ({ none: "No TLS", tls: "TLS", reality: "REALITY" })[tlsModeOf(outbound)];

const transportLabel = (outbound: JsonObject): string =>
  ({ raw: "Raw TCP", xhttp: "XHTTP", ws: "WebSocket", grpc: "gRPC", httpupgrade: "HTTPUpgrade", http: "HTTP", quic: "QUIC" })[
    transportKindOf(outbound)
  ];

const DialogTextField = ({
  id,
  label,
  value,
  hint,
  error,
  type = "text",
  min,
  max,
  ltr,
  placeholder,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  hint: string;
  error?: string;
  type?: "text" | "number";
  min?: number;
  max?: number;
  ltr?: boolean;
  placeholder?: string;
  disabled: boolean;
  onChange: (value: string) => void;
}) => (
  <div className="ui-field routing-outbound-dialog__field">
    <label className="ui-field__label" htmlFor={id}>{label}</label>
    <input
      id={id}
      className="ui-input"
      type={type}
      min={min}
      max={max}
      dir={ltr ? "ltr" : undefined}
      value={value}
      placeholder={placeholder}
      disabled={disabled}
      aria-invalid={error ? true : undefined}
      aria-describedby={error ? id + "-error" : id + "-hint"}
      onChange={(event) => onChange(event.target.value)}
    />
    {error ? (
      <p id={id + "-error"} className="ui-field__error" role="alert">{error}</p>
    ) : (
      <p id={id + "-hint"} className="ui-field__hint">{hint}</p>
    )}
  </div>
);

const parseRuleInput = (
  ruleEnabled: boolean,
  ruleValues: Record<RuleTextField, string>,
  ruleNetwork: "tcp" | "udp" | "",
): {
  rule: RoutingOutboundRuleInput | null;
  ruleError: string | null;
  ruleFields: Partial<Record<RuleTextField, string>>;
} => {
  if (!ruleEnabled) return { rule: null, ruleError: null, ruleFields: {} };
  const rule: RoutingOutboundRuleInput = {};
  const ruleFields: Partial<Record<RuleTextField, string>> = {};
  for (const field of ROUTING_OUTBOUND_RULE_FIELDS) {
    const entries = parseRuleListValue(ruleValues[field]);
    for (const entry of entries) {
      const problem = validateRoutingFieldToken(field, entry);
      if (problem && !ruleFields[field]) {
        ruleFields[field] = problem;
        break;
      }
    }
    if (entries.length > 0) rule[field] = entries;
  }
  if (ruleNetwork) rule.network = ruleNetwork;
  if (!routingOutboundRuleHasMatchers(rule)) {
    return {
      rule: null,
      ruleError: "Add at least one destination or choose a network so the rule does not match everything accidentally.",
      ruleFields,
    };
  }
  return { rule, ruleError: null, ruleFields };
};

export const RoutingOutboundDialog = ({
  open,
  config,
  index,
  onClose,
  onSave,
}: RoutingOutboundDialogProps) => {
  const baseId = useId();
  const [draft, setDraft] = useState<JsonObject>(() => {
    const existing = index === null ? null : routingOutbounds(config)[index] ?? null;
    return existing ? cloneProfileConfig(existing) : createRoutingOutboundDraft(config);
  });
  const [makeFinal, setMakeFinal] = useState(false);
  const [ruleEnabled, setRuleEnabled] = useState(false);
  const [ruleNetwork, setRuleNetwork] = useState<"tcp" | "udp" | "">("");
  const [ruleValues, setRuleValues] = useState<Record<RuleTextField, string>>(EMPTY_RULE_VALUES);
  const [errors, setErrors] = useState<OutboundDraftErrors>({});
  const tests = useOutboundTests();
  const server = readString(draft.server).trim();
  const port = Number(readOutboundFieldValue(draft, "server_port").trim());
  const serverTest = tests.get(outboundTestKey(server, port));
  const testResult = serverTest?.result;
  const [testInputError, setTestInputError] = useState<string | null>(null);
  const testError = testInputError ?? serverTest?.error;
  const [checkBusy, setCheckBusy] = useState(false);
  const [checkResult, setCheckResult] = useState<{ valid: boolean; diagnostics: DiagnosticView[] } | null>(null);
  const [checkError, setCheckError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const existing = index === null ? null : routingOutbounds(config)[index] ?? null;
    setDraft(existing ? cloneProfileConfig(existing) : createRoutingOutboundDraft(config));
    setMakeFinal(false);
    setRuleEnabled(false);
    setRuleNetwork("");
    setRuleValues(EMPTY_RULE_VALUES);
    setErrors({});
    setTestInputError(null);
    setCheckBusy(false);
    setCheckResult(null);
    setCheckError(null);
  }, [open, index]);

  const kind = readString(draft.type) || "vless";
  const tag = readString(draft.tag);
  const existingTag = index === null ? "" : readString(routingOutbounds(config)[index]?.tag);
  const existingUsage = index === null ? null : routingOutboundUsage(config, existingTag);
  const currentFinal = routingFinalTarget(config) || "direct";
  const busy = checkBusy;
  const hasErrors = Boolean(
    errors.tag ||
      errors.server ||
      errors.server_port ||
      errors.rule ||
      Object.values(errors.ruleFields ?? {}).some(Boolean),
  );

  const clearLiveResults = () => {
    setTestInputError(null);
    setCheckResult(null);
    setCheckError(null);
  };

  const updateDraftField = (field: ProfileFieldMeta, value: string) => {
    setDraft((current) => {
      const next = cloneProfileConfig(current);
      if (field.key === "type") {
        setOutboundKind(next, value);
        return next;
      }
      updateOutboundFieldValue(next, field, value);
      return next;
    });
    setErrors({});
    clearLiveResults();
  };

  const updateRuleField = (field: RuleTextField, value: string) => {
    setRuleValues((current) => ({ ...current, [field]: value }));
    setErrors((current) => ({ ...current, rule: undefined, ruleFields: { ...current.ruleFields, [field]: undefined } }));
  };

  const validateDraftInputs = ():
    | {
        ok: true;
        rule: RoutingOutboundRuleInput | null;
      }
    | { ok: false; errors: OutboundDraftErrors } => {
    const nextErrors: OutboundDraftErrors = {};
    const tagProblem = validateRoutingOutboundTag(config, draft, index);
    if (tagProblem) nextErrors.tag = tagProblem;
    const server = readString(draft.server).trim();
    if (!server) nextErrors.server = "Enter the server hostname or IP address from your provider.";
    const portText = readOutboundFieldValue(draft, "server_port").trim();
    const port = Number(portText);
    if (!portText || !Number.isInteger(port) || port < 1 || port > 65535) {
      nextErrors.server_port = "Enter a port between 1 and 65535 (most TLS-based servers use 443).";
    }
    const parsedRule = parseRuleInput(ruleEnabled, ruleValues, ruleNetwork);
    if (parsedRule.ruleError) nextErrors.rule = parsedRule.ruleError;
    if (Object.keys(parsedRule.ruleFields).length > 0) nextErrors.ruleFields = parsedRule.ruleFields;
    if (Object.values(nextErrors).some((value) => value !== undefined && (typeof value !== "object" || Object.keys(value).length > 0))) {
      return { ok: false, errors: nextErrors };
    }
    return { ok: true, rule: parsedRule.rule };
  };

  const save = () => {
    const validation = validateDraftInputs();
    if (!validation.ok) {
      setErrors(validation.errors);
      return;
    }
    const next = saveRoutingOutbound(config, draft, {
      index,
      makeFinal,
      rule: validation.rule,
    });
    onSave(next);
    onClose();
  };

  const testServer = () => {
    if (!server) {
      setTestInputError("Enter a server address before testing.");
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setTestInputError("Enter a port between 1 and 65535 before testing.");
      return;
    }
    setTestInputError(null);
    void runOutboundTest(server, port);
  };

  const validateDraft = async () => {
    const validation = validateDraftInputs();
    if (!validation.ok) {
      setErrors(validation.errors);
      return;
    }
    const candidate = saveRoutingOutbound(config, draft, {
      index,
      makeFinal,
      rule: validation.rule,
    });
    setCheckBusy(true);
    setCheckError(null);
    setCheckResult(null);
    try {
      const response = await statusApi.apply(candidate, true);
      setCheckResult({ valid: response.valid, diagnostics: response.diagnostics });
    } catch (failure) {
      setCheckError(describeFailure(failure));
    } finally {
      setCheckBusy(false);
    }
  };

  const renderField = (field: ProfileFieldMeta): ReactNode => {
    const id = baseId + "-outbound-" + field.key;
    const descId = id + "-description";
    const value = readOutboundFieldValue(draft, field.key);
    if (field.key === "type") {
      return (
        <div className="ui-field routing-outbound-dialog__field" key={field.key}>
          <label className="ui-field__label" htmlFor={id}>{field.label}</label>
          <select
            id={id}
            className="ui-input ui-select"
            value={value || "vless"}
            disabled={busy}
            aria-describedby={descId}
            onChange={(event) => updateDraftField(field, event.target.value)}
          >
            {withCurrentOption(field.options ?? OUTBOUND_KIND_OPTIONS, value || "vless").map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
          <p id={descId} className="ui-field__hint">{field.description}</p>
        </div>
      );
    }
    if (field.key === "tag") {
      return (
        <DialogTextField
          key={field.key}
          id={id}
          label={field.label}
          ltr
          value={tag}
          error={errors.tag}
          hint={field.description}
          disabled={busy}
          onChange={(nextTag) => {
            setDraft((current) => ({ ...current, tag: nextTag }));
            setErrors((current) => ({ ...current, tag: undefined }));
            clearLiveResults();
          }}
        />
      );
    }
    if (field.key === "server") {
      return (
        <DialogTextField
          key={field.key}
          id={id}
          label={field.label}
          ltr
          value={value}
          placeholder={field.placeholder}
          error={errors.server}
          hint={field.description}
          disabled={busy}
          onChange={(next) => updateDraftField(field, next)}
        />
      );
    }
    if (field.key === "server_port") {
      return (
        <DialogTextField
          key={field.key}
          id={id}
          label={field.label}
          type="number"
          min={1}
          max={65535}
          value={value}
          placeholder="443"
          error={errors.server_port}
          hint={field.description}
          disabled={busy}
          onChange={(next) => updateDraftField(field, next)}
        />
      );
    }
    if (field.kind === "select") {
      return (
        <div className="ui-field routing-outbound-dialog__field" key={field.key}>
          <label className="ui-field__label" htmlFor={id}>{field.label}</label>
          <select
            id={id}
            className="ui-input ui-select"
            value={value}
            disabled={busy}
            aria-describedby={descId}
            onChange={(event) => updateDraftField(field, event.target.value)}
          >
            {withCurrentOption(field.options ?? [], value).map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
          <p id={descId} className="ui-field__hint">{field.description}</p>
        </div>
      );
    }
    if (field.kind === "password") {
      return (
        <div className="ui-field routing-outbound-dialog__field" key={field.key}>
          <label className="ui-field__label" htmlFor={id}>{field.label}</label>
          <SecretInput
            id={id}
            label={field.label}
            value={value}
            dir={field.ltr ? "ltr" : undefined}
            placeholder={field.placeholder}
            describedBy={descId}
            onChange={(next) => updateDraftField(field, next)}
          />
          <p id={descId} className="ui-field__hint">{field.description}</p>
        </div>
      );
    }
    const detourListId = id + "-detours";
    const detourTags = field.key === "detour"
      ? Array.from(
          new Set(
            outboundTagOptions(config)
              .map((option) => option.value)
              .filter((option) => option && option !== tag),
          ),
        )
      : [];
    return (
      <div className="ui-field routing-outbound-dialog__field" key={field.key}>
        <label className="ui-field__label" htmlFor={id}>{field.label}</label>
        <input
          id={id}
          className="ui-input"
          type={field.kind === "number" ? "number" : "text"}
          value={value}
          disabled={busy}
          dir={field.ltr ? "ltr" : undefined}
          placeholder={field.key === "detour" ? "direct, reject or another outbound tag" : field.placeholder}
          list={field.key === "detour" ? detourListId : undefined}
          aria-describedby={descId}
          onChange={(event) => updateDraftField(field, event.target.value)}
        />
        {field.key === "detour" && (
          <datalist id={detourListId}>
            {detourTags.map((detour) => <option key={detour} value={detour} />)}
          </datalist>
        )}
        <p id={descId} className="ui-field__hint">{field.description}</p>
      </div>
    );
  };

  const baseFields = outboundBaseFields();
  const destinationFields = baseFields.filter((field) => ["type", "tag", "server", "server_port"].includes(field.key));
  const detourFields = baseFields.filter((field) => field.key === "detour");
  const credentialFields = protocolFields(kind, draft);
  const securityFields = tlsFields(draft);
  const streamFields = transportFields(draft);

  return (
    <Dialog
      open={open}
      size="wide"
      className="routing-outbound-dialog"
      title={index === null ? "Add outbound" : "Edit outbound" + (existingTag ? ": " + existingTag : "")}
      guidance="An outbound names a proxy path. Choose its server and transport, then optionally add a rule. Nothing is applied yet. Apply the draft in Routing Core to activate it."
      onClose={onClose}
      footer={<DialogActions dismiss={
        <Button onClick={onClose} disabled={busy}>Cancel</Button>
      } actions={
        <Button variant="primary" onClick={save} disabled={busy}>
            {index === null ? "Add outbound" : "Save outbound"}
          </Button>
      } />}
    >
      {hasErrors && (
        <ErrorBanner message="Fix the highlighted fields below before saving this outbound." />
      )}

      <section className="routing-outbound-dialog__section" aria-labelledby={baseId + "-destination-title"}>
        <header className="routing-outbound-dialog__section-head">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-destination-title"}>1. Where it connects</h3>
            <ContextHelp label="About the server fields"><p className="ui-field__hint">Server destination and the credentials your provider gave you.</p></ContextHelp>
          </div>
          <div className="routing-outbound-dialog__chips">
            <Badge tone="accent">{outboundKindLabel(kind)}</Badge>
          </div>
        </header>
        <div className="routing-outbound-dialog__grid">
          {destinationFields.map(renderField)}
          {credentialFields.map(renderField)}
        </div>
        {detourFields.length > 0 && (
          <details className="routing-outbound-dialog__details">
            <summary>Chain through another outbound (optional)</summary>
            <div className="routing-outbound-dialog__grid">{detourFields.map(renderField)}</div>
          </details>
        )}
      </section>

      <section className="routing-outbound-dialog__section" aria-labelledby={baseId + "-security-title"}>
        <header className="routing-outbound-dialog__section-head">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-security-title"}>2. Security and transport</h3>
            <ContextHelp label="About security and transport"><p className="ui-field__hint">How the connection is encrypted and framed. Keep defaults unless your provider specifies otherwise.</p></ContextHelp>
          </div>
          <div className="routing-outbound-dialog__chips">
            <Badge tone={tlsModeOf(draft) === "none" ? "neutral" : "success"}>{tlsLabel(draft)}</Badge>
            <Badge>{transportLabel(draft)}</Badge>
          </div>
        </header>
        <div className="routing-outbound-dialog__grid">
          {securityFields.map(renderField)}
          {streamFields.map(renderField)}
        </div>
        <SecurityTip tip={SECURITY_TIPS[2]} enabled={
          open && profilePolicy(config) !== "require" && outboundLacksHybrid(draft)
        } />
      </section>

      <section className="routing-outbound-dialog__section" aria-labelledby={baseId + "-routing-title"}>
        <header className="routing-outbound-dialog__section-head">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-routing-title"}>3. Routing</h3>
            <ContextHelp label="About outbound rules"><p className="ui-field__hint">Decide what traffic uses this outbound. You can also change this later in the rules list.</p></ContextHelp>
          </div>
        </header>
        <Switch
          checked={makeFinal}
          onChange={(checked) => {
            setMakeFinal(checked);
            clearLiveResults();
          }}
          disabled={busy}
          label="Use as final fallback for unmatched traffic"
          essentialHint
          hint={
            makeFinal
              ? "Unmatched traffic will use " + (tag.trim() || "this outbound") + " instead of " + currentFinal + "."
              : "Current final fallback: " + currentFinal + ". Leave off to keep it unchanged."
          }
        />
        {existingUsage && (
          <p className="ui-field__hint" role="status">
            {existingUsage.isFinal || existingUsage.ruleIndexes.length > 0
              ? "Currently selected by " +
                [
                  existingUsage.isFinal ? "final fallback" : "",
                  existingUsage.ruleIndexes.length > 0
                    ? "rule" + (existingUsage.ruleIndexes.length === 1 ? " " : "s ") +
                      existingUsage.ruleIndexes.map((ruleIndex) => "#" + String(ruleIndex + 1)).join(", ")
                    : "",
                ]
                  .filter(Boolean)
                  .join(" and ") +
                "."
              : "Not selected by any rule or final fallback yet."}
          </p>
        )}
        <Switch
          checked={ruleEnabled}
          onChange={(checked) => {
            setRuleEnabled(checked);
            setErrors((current) => ({ ...current, rule: undefined, ruleFields: {} }));
            clearLiveResults();
          }}
          disabled={busy}
          label="Add a routing rule for this outbound"
          essentialHint hint="Appends one rule that sends matching traffic to this outbound. Earlier rules win; reorder if needed."
        />
        {ruleEnabled && (
          <div className="routing-outbound-dialog__rule" role="group" aria-label="New routing rule">
            <div className="routing-outbound-dialog__grid">
              <SelectField
                label="Network"
                value={ruleNetwork}
                disabled={busy}
                hint="Transport this rule applies to. Choose Any to match every network."
                onChange={(event) => {
                  setRuleNetwork(event.target.value as "tcp" | "udp" | "");
                  clearLiveResults();
                }}
              >
                <option value="">Any network</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </SelectField>
              {ROUTING_OUTBOUND_RULE_FIELDS.map((field) => (
                <TextAreaField
                  key={field}
                  id={baseId + "-rule-" + field}
                  label={RULE_FIELD_COPY[field].label}
                  ltr
                  rows={2}
                  value={ruleValues[field]}
                  error={errors.ruleFields?.[field]}
                  hint={RULE_FIELD_COPY[field].hint}
                  disabled={busy}
                  onChange={(event) => updateRuleField(field, event.target.value)}
                />
              ))}
            </div>
            {errors.rule && <p className="routing-field-error" role="alert">{errors.rule}</p>}
          </div>
        )}
      </section>

      <section className="routing-outbound-dialog__section" aria-labelledby={baseId + "-live-title"}>
        <header className="routing-outbound-dialog__section-head">
          <div className="ui-panel__heading-with-help">
            <h3 id={baseId + "-live-title"}>4. Live test</h3>
            <ContextHelp label="About the outbound checks">
              <p className="ui-field__hint">
                Test the server’s TCP endpoint in the background or run the daemon checker on the draft.
                Server TCP only proves the daemon can open a TCP connection. Credentials and the proxy
                handshake are checked when you connect.
              </p>
            </ContextHelp>
          </div>
          <div className="routing-outbound-dialog__actions">
            <Button size="sm" loading={serverTest?.running} disabled={busy} onClick={testServer}>
              Test server
            </Button>
            {!serverTest?.running && (testResult || testError) && <Button size="sm" onClick={() => {
              clearOutboundTest(server, port);
              setTestInputError(null);
            }}>Clear server result</Button>}
            <Button size="sm" loading={checkBusy} disabled={busy} onClick={() => void validateDraft()}>
              Validate draft
            </Button>
            {!checkBusy && (checkResult || checkError) && <Button size="sm" onClick={() => {
              setCheckResult(null);
              setCheckError(null);
            }}>Clear draft validation</Button>}
          </div>
        </header>
        <p className="ui-field__hint" dir="ltr">
          Target: <strong>{readString(draft.server).trim() || "server not set"}:{readOutboundFieldValue(draft, "server_port").trim() || "port not set"}</strong>
        </p>
        {serverTest?.running && <p className="ui-field__hint" role="status">Testing the server in the background…</p>}
        {testError && <ErrorBanner message={testError} />}
        {checkError && <ErrorBanner message={checkError} />}
        {(testResult || checkResult) && (
          <div className="routing-live-test" role="status" aria-live="polite">
            <div className="log-table-wrap" role="region" aria-label="Outbound test results" tabIndex={0}>
              <table className="ui-table routing-live-table">
                <caption className="ui-visually-hidden">Live outbound test results</caption>
                <thead>
                  <tr>
                    <th scope="col">Check</th>
                    <th scope="col">Result</th>
                    <th scope="col" data-align="end">Latency</th>
                    <th scope="col">Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {testResult && (
                    <tr>
                      <td>
                        Server TCP
                        <span className="ui-field__hint" dir="ltr"> {testResult.server}:{testResult.port}</span>
                      </td>
                      <td>
                        <StatusBadge status={testResult.status === "reachable" ? "Reachable" : "Failed"} />
                      </td>
                      <td dir="ltr" data-align="end">{testResult.latency_ms != null ? testResult.latency_ms + " ms" : "—"}</td>
                      <td className="routing-live-table__detail"><TruncatedText text={testResult.detail} maxChars={160} /></td>
                    </tr>
                  )}
                  {checkResult && (
                    <tr>
                      <td>Draft validation</td>
                      <td>
                        <StatusBadge status={checkResult.valid ? "Valid" : "Issues found"} tone={checkResult.valid ? "success" : "danger"} />
                      </td>
                      <td dir="ltr">—</td>
                      <td className="routing-live-table__detail">
                        {checkResult.valid
                          ? "No daemon checker issues found for the draft document."
                          : checkResult.diagnostics.length + " diagnostic(s) need attention."}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            {checkResult && checkResult.diagnostics.length > 0 && (
              <ul className="routing-diagnostics" aria-label="Draft validation diagnostics">
                {checkResult.diagnostics.map((diagnostic, diagnosticIndex) => (
                  <li key={diagnostic.code + "-" + String(diagnosticIndex)}>
                    <Badge tone={diagnostic.severity === "error" ? "danger" : "warning"}>{diagnostic.code}</Badge>
                    <span className="ui-code" dir="ltr">
                      <TruncatedText text={diagnostic.pointer || "/"} maxChars={48} dir="ltr" />
                    </span>
                    <TruncatedText text={diagnostic.message} maxChars={110} />
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>
    </Dialog>
  );
};
