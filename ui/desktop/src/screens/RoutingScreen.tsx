import { notify } from "../notifications";
import { createBackgroundTests } from "../backgroundTests";
import { useEffect, useMemo, useState } from "react";
import { gamingApi, routingApi, statusApi, type BypassJobView, type BypassPresetView, type DiagnosticView } from "../daemonApi";
import { useI18n } from "../i18n";
import { useUiMode } from "../uiMode";
import { useDesktopLayout } from "../desktopLayout";
import { editProfileJsonc, parseProfileJsonc, type JsonObject } from "../profileConfig";
import {
  addOptimizerDirectRules,
  createEmptyRoutingConfig,
  parseRoutingConfig,
  routingFinalTarget,
  routingRuleTarget,
  serializeRoutingConfig,
  type OptimizerDirectDomain,
} from "../routingConfig";
import { RoutingCoreVisualEditor } from "./RoutingCoreEditor";
import { RoutingRecommendations } from "./RoutingRecommendations";
import { Badge, Button, ContextHelp, Dialog, DialogActions, ErrorBanner, moveTabSelection, Panel, StatusBadge, TextAreaField, TextField } from "../components/ui";
import { JsoncEditor } from "../components/JsoncEditor";
import { TruncatedText } from "../components/TruncatedText";
import { describeFailure } from "./SettingsScreen";
import { shouldPoll } from "../polling";

export interface RouteRuleSummary {
  index: number;
  outbound: string;
  summary: string;
}

export interface RoutingSummary {
  final: string;
  rules: RouteRuleSummary[];
  outbounds: string[];
}

const describeRule = (rule: Record<string, unknown>): string => {
  const parts: string[] = [];
  for (const key of ["domain", "domain_suffix", "domain_keyword", "ip_cidr", "geosite", "geoip", "network", "protocol", "process_name"]) {
    const value = rule[key];
    if (Array.isArray(value) && value.length) parts.push(`${key}=${value.join(",")}`);
    else if (typeof value === "string" && value) parts.push(`${key}=${value}`);
  }
  return parts.length ? parts.join(" ") : "catch-all";
};

export const summarizeRouting = (source: string): RoutingSummary | null => {
  let parsed: unknown;
  try {
    parsed = parseProfileJsonc(source);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const document = parsed as {
    outbounds?: unknown;
    route?: { final?: unknown; final_balancer?: unknown; rules?: unknown };
  };
  const outbounds = Array.isArray(document.outbounds)
    ? document.outbounds
        .map((entry) => (entry && typeof entry === "object" ? (entry as { tag?: unknown }).tag : null))
        .filter((tag): tag is string => typeof tag === "string")
    : [];
  const rules: RouteRuleSummary[] = Array.isArray(document.route?.rules)
    ? document.route.rules.map((entry, index) => {
        const rule = entry && typeof entry === "object" ? (entry as Record<string, unknown>) : {};
        const outbound = routingRuleTarget(rule) || "missing";
        return { index, outbound, summary: describeRule(rule) };
      })
    : [];
  const final = routingFinalTarget(document) || "direct";
  return { final, rules, outbounds };
};

export const diagnosticsFromApply = (
  diagnostics: Array<{ code: string; severity: string; pointer: string; message: string; detail?: string | null }>,
): DiagnosticView[] => diagnostics.map((diagnostic) => ({ ...diagnostic }));

export const bypassJobLabel = (job: BypassJobView): string => {
  if (job.status === "completed") {
    if (!job.result) return "Completed";
    if (job.result.applied) return "Downloaded and applied";
    if (job.result.valid) return "Downloaded; not applied";
    return "Downloaded with validation errors";
  }
  if (job.status === "error") return "Download failed";
  switch (job.stage) {
    case "queued":
      return "Starting download";
    case "fetching-profile":
      return "Downloading bypass profile";
    case "resolving-rule-sets":
      return "Downloading rule-sets";
    case "validating":
      return "Validating routing rules";
    case "applying":
      return "Applying routing configuration";
    default:
      return "Working";
  }
};

export interface RoutingScreenProps {
  initialSource?: string;
  initialValidation?: { valid: boolean; diagnostics: DiagnosticView[] };
  initialPresets?: BypassPresetView[];
  initialBypassJob?: BypassJobView;
  initialMode?: "ui" | "json";
  onOpenConnection?: () => void;
  onOpenDns?: () => void;
}

type RouteValidation = { valid: boolean; diagnostics: DiagnosticView[] };
const routeValidations = createBackgroundTests<string, RouteValidation>(1);

interface RoutingScreenSession {
  source: string;
  savedSource: string;
  validation: RouteValidation | null;
  presets: BypassPresetView[];
  bypassSource: string;
  bypassJob: BypassJobView | null;
  error: string | null;
}

// Navigation unmounts inactive screens; keep the applied routing document and job
// outcome in memory for the app session (never in persistent web storage, which
// could retain credentials from an edited profile).
let routingScreenSession: RoutingScreenSession | null = null;

export const RoutingScreen = (props: RoutingScreenProps) => {
  const { t, formatBytes } = useI18n();
  const { isAdvanced } = useUiMode();
  const { layout } = useDesktopLayout();
  const useSession =
    props.initialSource === undefined
    && props.initialValidation === undefined
    && props.initialPresets === undefined
    && props.initialBypassJob === undefined;
  const restored = useSession ? routingScreenSession : null;
  const {
    initialSource,
    initialValidation,
    initialPresets,
    initialBypassJob,
    initialMode,
    onOpenConnection,
    onOpenDns,
  } = props;
  const [mode, setMode] = useState<"ui" | "json">(
    initialMode ?? (isAdvanced ? "json" : "ui"),
  );
  const [modeError, setModeError] = useState<string | null>(null);
  const [source, setSource] = useState(initialSource ?? restored?.source ?? "");
  const [savedSource, setSavedSource] = useState(
    initialSource ?? restored?.savedSource ?? "",
  );
  const [savedValidation, setValidation] = useState(
    initialValidation ?? restored?.validation ?? null,
  );
  const [presets, setPresets] = useState<BypassPresetView[]>(
    initialPresets ?? restored?.presets ?? [],
  );
  const [bypassSource, setBypassSource] = useState(restored?.bypassSource ?? "");
  const [bypassJob, setBypassJob] = useState<BypassJobView | null>(
    initialBypassJob ?? restored?.bypassJob ?? null,
  );
  const [mutationBusy, setBusy] = useState(restored?.bypassJob?.status === "running");
  const [optimizerDirectDomains, setOptimizerDirectDomains] = useState<OptimizerDirectDomain[]>([]);
  const readOptimizerDirectDomains = async (): Promise<OptimizerDirectDomain[]> => {
    try {
      const status = await gamingApi.status();
      const domains = status.optimizer_direct_domains
        ? status.optimizer_direct_domains.map((route) => ({ host: route.host, subdomains: route.subdomains }))
        : (status.domain_routes ?? [])
          .filter((route) => route.enabled)
          .map((route) => ({ host: route.host, subdomains: route.subdomains }));
      setOptimizerDirectDomains(domains);
      return domains;
    } catch {
      return optimizerDirectDomains;
    }
  };
  const validationTest = routeValidations.useTests().get("current");
  const draftValidation = validationTest?.input === source ? validationTest : undefined;
  const validation = draftValidation ? draftValidation.result ?? null : savedValidation;
  const busy = mutationBusy || validationTest?.running === true;
  const [error, setError] = useState<string | null>(restored?.error ?? null);
  const [confirmApply, setConfirmApply] = useState(false);
  const dirty = source !== savedSource;
  const summary = useMemo(() => summarizeRouting(source), [source]);
  const parsedConfig = useMemo(() => parseRoutingConfig(source), [source]);
  const diagnostics = validation?.diagnostics ?? [];

  const switchMode = (next: "ui" | "json") => {
    if (next === mode) return;
    setModeError(null);
    if (next === "ui" && !parseRoutingConfig(source)) {
      setModeError("Fix JSON syntax errors in Advanced JSON before switching to the visual editor.");
      document.getElementById("routing-editor-mode-json")?.focus({ preventScroll: true });
      return;
    }
    setMode(next);
  };

  const updateDraft = (next: JsonObject) => {
    const managed = addOptimizerDirectRules(next, optimizerDirectDomains);
    const restored = JSON.stringify(managed) !== JSON.stringify(next);
    setSource(editProfileJsonc(source, managed));
    setModeError(null);
    setValidation(null);
    if (restored) {
      notify("Optimizer direct domain rules were restored. Remove the domain in Optimizer → Service routes to return it to normal routing.");
    }
  };

  const updateVisualConfig = (next: JsonObject) => {
    try {
      updateDraft(next);
    } catch (failure) {
      setModeError(failure instanceof Error ? failure.message : "Edit this section in Advanced JSON.");
    }
  };

  useEffect(() => {
    if (!useSession) return;
    routingScreenSession = {
      source,
      savedSource,
      validation: savedValidation,
      presets,
      bypassSource,
      bypassJob,
      error,
    };
  }, [
    useSession,
    source,
    savedSource,
    savedValidation,
    presets,
    bypassSource,
    bypassJob,
    error,
  ]);

  useEffect(() => {
    let alive = true;
    routingApi
      .bypassCatalog()
      .then((catalog) => {
        if (!alive) return;
        if (catalog.presets.length > 0) setPresets(catalog.presets);
      })
      .catch(() => {
        // Presets stay empty when the daemon is unreachable; custom sources still work.
      });
    if (useSession && !restored) {
      routingApi
        .currentConfig()
        .then((response) => {
          if (!alive || response.config === null || response.config === undefined) return;
          const rendered = JSON.stringify(response.config, null, 2);
          setSource((current) => (current.trim() ? current : rendered));
          setSavedSource((current) => (current.trim() ? current : rendered));
        })
        .catch(() => {
          // Keep the local/empty editor when applied-config readback is unavailable.
        });
    }
    if (useSession) {
      gamingApi
        .status()
        .then((status) => {
          if (!alive) return;
          setOptimizerDirectDomains(
            status.optimizer_direct_domains
              ? status.optimizer_direct_domains.map((route) => ({ host: route.host, subdomains: route.subdomains }))
              : (status.domain_routes ?? [])
                .filter((route) => route.enabled)
                .map((route) => ({ host: route.host, subdomains: route.subdomains })),
          );
        })
        .catch(() => {
          // Optimizer status is optional; routing reset still works without its saved domains.
        });
    }
    if (!initialSource) {
      statusApi
        .status()
        .then(() => {
          if (!alive) return;
        })
        .catch((failure) => {
          if (!alive) return;
          setError(describeFailure(failure));
        });
    }
    return () => { alive = false; };
  }, [initialSource]);

  const parseConfig = (): JsonObject | null => {
    try {
      return parseProfileJsonc(source);
    } catch {
      setError("Routing document is not valid JSONC; run validation for exact diagnostics.");
      return null;
    }
  };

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

  const validate = async () => {
    if (busy) return;
    setError(null);
    const config = parseConfig();
    if (config === null) return;
    const domains = await readOptimizerDirectDomains();
    const managed = addOptimizerDirectRules(config, domains);
    const restored = JSON.stringify(managed) !== JSON.stringify(config);
    const validationSource = restored ? editProfileJsonc(source, managed) : source;
    if (restored) {
      setSource(validationSource);
      setValidation(null);
      notify("Optimizer direct domain rules were restored. Remove the domain in Optimizer → Service routes to return it to normal routing.");
    }
    void routeValidations.run("current", validationSource, async () => {
      const response = await statusApi.apply(managed, true);
      notify(response.valid ? "Routing configuration validates cleanly." : "Validation found errors; nothing was applied.");
      return { valid: response.valid, diagnostics: response.diagnostics };
    });
  };

  const applyBypassJob = (job: BypassJobView) => {
    if (job.status === "error") {
      setError(job.error ?? job.message ?? "Bypass download failed.");
      return;
    }
    const response = job.result;
    if (!response) {
      notify(job.message || "Bypass download completed.");
      return;
    }
    const rendered = JSON.stringify(response.config, null, 2);
    routeValidations.clearFinished("current");
    setSource(rendered);
    if (response.applied) setSavedSource(rendered);
    setValidation({ valid: response.valid, diagnostics: response.diagnostics });
    const details = `${response.rule_count} rule(s) from ${response.rule_set_count} rule-set(s)`;
    if (response.applied) {
      notify(`${response.name}: ${details} downloaded and applied at generation ${response.generation}.`);
    } else if (response.valid) {
      notify(`${response.name}: ${details} downloaded; apply the document to activate it.`);
    } else {
      notify(`${response.name}: ${details} downloaded; validation found ${response.diagnostics.length} issue(s), not applied.`);
    }
  };

  useEffect(() => {
    if (!bypassJob || bypassJob.status !== "running") return;
    let alive = true;
    const jobId = bypassJob.id;
    const timer = setInterval(() => {
      if (!shouldPoll()) return;
      routingApi
        .bypassJob(jobId)
        .then((next) => {
          if (!alive) return;
          setBypassJob(next);
          if (next.status !== "running") {
            setBusy(false);
            applyBypassJob(next);
          }
        })
        .catch((failure) => {
          if (!alive) return;
          setError(describeFailure(failure));
          setBusy(false);
        });
    }, 350);
    return () => {
      alive = false;
      clearInterval(timer);
    };
    // The interval only depends on the active job id/status.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bypassJob?.id, bypassJob?.status]);

  const runBypass = (request: { preset?: string; source?: string }) => {
    if (busy) return;
    let baseConfig: unknown | undefined;
    if (source.trim()) {
      try {
        baseConfig = parseProfileJsonc(source);
      } catch {
        setError("Routing document must be valid JSONC before applying a bypass list.");
        return;
      }
    }
    setBusy(true);
    setError(null);
    setBypassJob(null);
    routingApi
      .startBypassJob({
        ...request,
        ...(baseConfig === undefined ? {} : { base_config: baseConfig }),
        apply: true,
      })
      .then((job) => {
        setBypassJob(job);
        if (job.status !== "running") {
          setBusy(false);
          applyBypassJob(job);
        }
      })
      .catch((failure) => {
        setError(describeFailure(failure));
        setBusy(false);
      });
  };

  const apply = () => {
    setConfirmApply(false);
    void act(async () => {
      const config = parseConfig();
      if (config === null) return;
      const domains = await readOptimizerDirectDomains();
      const managed = addOptimizerDirectRules(config, domains);
      const restored = JSON.stringify(managed) !== JSON.stringify(config);
      const appliedSource = restored ? editProfileJsonc(source, managed) : source;
      if (restored) {
        setSource(appliedSource);
        notify("Optimizer direct domain rules were restored. Remove the domain in Optimizer → Service routes to return it to normal routing.");
      }
      const response = await statusApi.apply(managed, false);
      routeValidations.clearFinished("current");
      setValidation({ valid: response.valid, diagnostics: response.diagnostics });
      if (response.applied) {
        setSavedSource(appliedSource);
        notify(`Routing configuration applied at generation ${response.generation}.`);
      } else {
        notify("Configuration was not applied; fix validation errors.");
      }
    });
  };

  const createStarterDocument = () => {
    setSource(serializeRoutingConfig(createEmptyRoutingConfig()));
    setValidation(null);
  };

  return (
    <div className="routing-screen">
      <div className="routing-feedback" aria-live="polite">
        {error && <ErrorBanner message={error} />}
        {draftValidation?.error && <ErrorBanner message={draftValidation.error} />}
      </div>
      <div className="routing-quick-options">
      <Panel
        title="Bypass lists"
        shortcut="routing.bypass"
        guidance="Download bypass profiles, expand their geosite/geoip rule-sets, merge the rules into the current document and apply them."
      >
        {presets.length > 0 && (
          <div className="routing-bypass-presets">
            {presets.map((preset) => (
              <div key={preset.id} className="routing-bypass-preset-row">
                <button type="button" className="routing-bypass-preset" disabled={busy}
                  onClick={() => runBypass({ preset: preset.id })}>
                  <span className="routing-bypass-preset__header">
                    <strong>{preset.name}</strong>
                    <Badge tone="accent">Download &amp; apply</Badge>
                  </span>
                  {layout === "detailed" && <span className="routing-bypass-preset__description">{preset.description}</span>}
                </button>
                {layout === "compact" && <ContextHelp label={preset.name}><p>{preset.description}</p></ContextHelp>}
              </div>
            ))}
          </div>
        )}
        <div className="routing-bypass-custom">
          <TextField
            label={layout === "compact" ? "Bypass source" : "Custom bypass profile source"}
            shortcut="routing.bypass-source"
            ltr
            value={bypassSource}
            onChange={(event) => setBypassSource(event.target.value)}
            placeholder="https://... or encoded route link"
            hint={layout === "compact" ? "Use a URL, route link, or inline JSON."
              : "Accepts HTTP(S) profile/rule-set URLs, encoded route links, or inline profile JSON/rule arrays. Rule-sets download fresh on every apply."}
          />
          <Button
            variant="primary"
            shortcut="routing.bypass-apply"
            loading={busy}
            disabled={busy || !bypassSource.trim()}
            onClick={() => runBypass({ source: bypassSource.trim() })}
          >
            Download &amp; apply source
          </Button>
        </div>
        {(layout === "detailed" || bypassJob) && <div
          className="routing-bypass-status"
          role="status"
          aria-live="polite"
          data-status={bypassJob?.status ?? "idle"}
          data-stage={bypassJob?.stage ?? "idle"}
        >
          <div className="routing-bypass-status__row">
            <strong>{bypassJob ? bypassJobLabel(bypassJob) : "Ready"}</strong>
            <span dir="ltr">{bypassJob?.progress ?? 0}%</span>
          </div>
          <div
            className="ui-progress"
            role="progressbar"
            aria-label="Bypass download progress"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={bypassJob?.progress ?? 0}
          >
            <div className="ui-progress__track">
              <div
                className="ui-progress__fill"
                style={{ inlineSize: `${bypassJob?.progress ?? 0}%` }}
              />
            </div>
          </div>
          <div className="routing-bypass-status__row routing-bypass-status__detail">
            <span className="ui-field__hint routing-bypass-status__message">
              {bypassJob ? (
                <TruncatedText
                  text={bypassJob.error ?? bypassJob.message}
                  maxChars={140}
                />
              ) : (
                "No bypass download running."
              )}
            </span>
            {bypassJob && (bypassJob.downloaded_files > 0 || bypassJob.downloaded_bytes > 0) && (
              <span className="ui-field__hint routing-bypass-status__files" dir="ltr">
                {bypassJob.downloaded_files} file(s) · {formatBytes(bypassJob.downloaded_bytes)} downloaded
              </span>
            )}
          </div>
        </div>}
      </Panel>

      <RoutingRecommendations config={parsedConfig} busy={busy} onChange={updateDraft} />
      </div>

      <div className="routing-layout">
        <Panel
          title="Routing profile editor"
          shortcut="routing.editor"
          guidance={layout === "compact"
            ? "Rules are evaluated from top to bottom. Edit the same routing draft visually or as JSON, then validate and apply it."
            : "Build outbounds, groups, rules and the final route visually, or switch to Advanced JSON."}
          actions={
            <>
              <StatusBadge status={dirty ? "unsaved" : "saved"} />
              {onOpenConnection && (
                <Button size="sm" variant="secondary" shortcut="routing.open-connection" onClick={onOpenConnection}>
                  Open Connection
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                shortcut="routing.reset-changes"
                disabled={busy || !dirty}
                onClick={() => {
                  setSource(savedSource);
                  setValidation(null);
                  setModeError(null);
                }}
              >
                Reset changes
              </Button>
              <Button shortcut="routing.validate" loading={busy} onClick={validate}>Validate route</Button>
              {!busy && (validation || draftValidation?.error) && <Button onClick={() => {
                if (draftValidation) routeValidations.clearFinished("current");
                setValidation(null);
              }}>Clear validation</Button>}
              <Button shortcut="routing.apply" variant="primary" loading={busy} disabled={busy || !dirty} onClick={() => setConfirmApply(true)}>
                {t("common.apply")}
              </Button>
            </>
          }
        >
          <div className="routing-mode-bar">
            <div className="ui-tabs__list routing-mode-tabs" role="tablist" aria-label="Routing editor mode" aria-orientation="horizontal"
              onKeyDown={moveTabSelection}>
              <button
                type="button"
                role="tab"
                id="routing-editor-mode-ui"
                aria-selected={mode === "ui"}
                aria-controls="routing-editor-panel"
                tabIndex={mode === "ui" ? 0 : -1}
                data-shortcut="routing.tab.visual"
                className={"ui-tabs__tab" + (mode === "ui" ? " ui-tabs__tab--active" : "")}
                onClick={() => switchMode("ui")}
              >
                Visual editor
              </button>
              <button
                type="button"
                role="tab"
                id="routing-editor-mode-json"
                aria-selected={mode === "json"}
                aria-controls="routing-editor-panel"
                tabIndex={mode === "json" ? 0 : -1}
                data-shortcut="routing.tab.json"
                className={"ui-tabs__tab" + (mode === "json" ? " ui-tabs__tab--active" : "")}
                onClick={() => switchMode("json")}
              >
                Advanced JSON
              </button>
            </div>
            {layout === "detailed" && <span className="ui-field__hint">
              {mode === "ui"
                ? "Edit outbounds, groups, rules and the final route visually."
                : "Raw JSONC editing with comments, unknown fields and diagnostics."}
            </span>}
          </div>
          {modeError && <ErrorBanner message={modeError} />}
          <div
            id="routing-editor-panel"
            data-shortcut="routing.editor-panel"
            role="tabpanel"
            aria-labelledby={mode === "ui" ? "routing-editor-mode-ui" : "routing-editor-mode-json"}
          >
            {mode === "ui" ? (
              !source.trim() ? (
                <div className="routing-core-empty-document">
                  <p className="ui-field__hint">
                    No routing document loaded yet. Create one visually or switch to Advanced JSON.
                  </p>
                  <div className="routing-core-empty-document__actions">
                    <Button variant="primary" shortcut="routing.starter-create" onClick={createStarterDocument}>Create routing document</Button>
                    <Button shortcut="routing.open-json" onClick={() => setMode("json")}>Open Advanced JSON</Button>
                  </div>
                </div>
              ) : !parsedConfig ? (
                <div className="routing-core-empty-document">
                  <p className="ui-field__hint">
                    Document has syntax errors or is not parsed yet; fix it in Advanced JSON, then
                    return to the visual editor.
                  </p>
                  <div className="routing-core-empty-document__actions">
                    <Button shortcut="routing.open-json" onClick={() => setMode("json")}>Open Advanced JSON</Button>
                  </div>
                </div>
              ) : (
                <RoutingCoreVisualEditor
                  config={parsedConfig}
                  dirty={dirty}
                  disabled={busy}
                  optimizerDirectDomains={optimizerDirectDomains}
                  loadOptimizerDirectDomains={readOptimizerDirectDomains}
                  onChange={updateVisualConfig}
                  onOpenConnection={onOpenConnection}
                  onOpenDns={onOpenDns}
                />
              )
            ) : (
              <>
                <JsoncEditor
                  label="Routing JSONC document"
                  value={source}
                  onChange={(next) => {
                    setSource(next);
                    setModeError(null);
                    setValidation(null);
                  }}
                  diagnostics={diagnostics}
                  invalid={Boolean(validation && !validation.valid)}
                  rows={22}
                  footer="Comments are preserved in the editor text; applied configurations are validated by the same checker as the CLI."
                  onFormat={undefined}
                  onCheck={validate}
                  busy={busy}
                />
                {!initialSource && (
                  <TextAreaField
                    label="Starter routing document"
                    ltr
                    rows={4}
                    value={'{\n  "config_version": 1,\n  "outbounds": [{ "type": "vless", "tag": "proxy" }],\n  "route": { "rules": [{ "domain_suffix": [".example"], "outbound": "proxy" }], "final": "proxy" }\n}'}
                    onChange={(event) => setSource(event.target.value)}
                    hint="Paste or edit a full configuration document; the summary updates when it parses."
                  />
                )}
              </>
            )}
          </div>
          {(layout === "detailed" || draftValidation?.running || validation || !parsedConfig) && <div className="routing-validation-row">
            <div className="editor-validation" role="status" aria-live="polite">
              <span>
                {draftValidation?.running ? "Validating the routing draft in the background…"
                  : !source.trim()
                  ? "No routing document loaded yet."
                  : !parsedConfig
                    ? "Document has syntax errors or is not parsed yet; run validation to see diagnostics."
                    : validation
                      ? validation.valid
                        ? "No error diagnostics."
                        : diagnostics.length + " diagnostic(s) need attention."
                      : "Document parsed; not validated yet."}
              </span>
              {validation && (
                <StatusBadge status={validation.valid ? "valid" : "invalid"} />
              )}
            </div>
            {diagnostics.length > 0 && (
              <ul className="routing-diagnostics" aria-label="Routing diagnostics">
                {diagnostics.map((diagnostic, index) => (
                  <li key={diagnostic.code + "-" + String(index)}>
                    <Badge tone={diagnostic.severity === "error" ? "danger" : "warning"}>
                      {diagnostic.code}
                    </Badge>
                    <span className="ui-code" dir="ltr">
                      <TruncatedText text={diagnostic.pointer || "/"} maxChars={48} dir="ltr" />
                    </span>
                    <TruncatedText text={diagnostic.message} maxChars={110} />
                  </li>
                ))}
              </ul>
            )}
          </div>}
        </Panel>

        <div className="routing-side">
          <Panel title="Rule summary" shortcut="routing.summary"
            guidance="Parsed from the current editor text.">
            {!summary ? (
              <p className="ui-field__hint" role="status">Document has syntax errors or is not parsed yet; run validation to see diagnostics.</p>
            ) : (
              <>
                <dl className="connection-metrics__grid">
                  <div className="ui-kv">
                    <dt>Final outbound</dt>
                    <dd className="ui-code" dir="ltr">
                      <TruncatedText text={summary.final} maxChars={36} dir="ltr" />
                    </dd>
                  </div>
                  <div className="ui-kv"><dt>Rules</dt><dd>{summary.rules.length}</dd></div>
                  <div className="ui-kv"><dt>Outbounds</dt><dd>{summary.outbounds.length}</dd></div>
                </dl>
                {layout === "detailed" && (summary.rules.length === 0 ? (
                  <p className="ui-field__hint">No routing rules; all unmatched traffic uses the final outbound.</p>
                ) : (
                  <ol className="routing-rules">
                    {summary.rules.map((rule) => (
                      <li key={rule.index}>
                        <Badge tone="info">#{rule.index + 1}</Badge>
                        <span className="ui-code" dir="ltr">
                          <TruncatedText text={rule.outbound} maxChars={32} dir="ltr" />
                        </span>
                        <span className="ui-field__hint routing-rules__summary" dir="ltr">
                          {rule.summary}
                        </span>
                      </li>
                    ))}
                  </ol>
                ))}
                {layout === "detailed" && summary.outbounds.length > 0 && (
                  <div className="routing-outbounds">
                    {summary.outbounds.map((tag) => <Badge key={tag}>{tag}</Badge>)}
                  </div>
                )}
              </>
            )}
          </Panel>
          <Panel title="Validation" shortcut="routing.validation"
            guidance="Latest daemon checker result.">
            {validation ? (
              <p>
                <StatusBadge status={validation.valid ? "pass" : "fail"} />{" "}
                {validation.valid ? "No error diagnostics." : `${diagnostics.length} diagnostic(s) need attention.`}
              </p>
            ) : (
              <p className="ui-field__hint">Not validated yet.</p>
            )}
          </Panel>
        </div>
      </div>
      <Dialog
        open={confirmApply}
        title="Apply routing configuration?"
        onClose={() => setConfirmApply(false)}
        footer={<DialogActions dismiss={
          <Button shortcut="routing.confirm-cancel" onClick={() => setConfirmApply(false)}>Cancel</Button>
        } actions={
          <Button shortcut="routing.confirm-apply" variant="primary" onClick={apply}>Apply configuration</Button>
        } />}
      >
        <p>Applying bumps the active configuration generation and can change how every flow is routed.</p>
      </Dialog>
    </div>
  );
};
