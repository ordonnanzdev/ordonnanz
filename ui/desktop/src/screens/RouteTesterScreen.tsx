import { useState } from "react";
import { networkApi, type RouteTraceResponse } from "../daemonApi";
import { useI18n } from "../i18n";
import { Button, EmptyState, ErrorBanner, KeyValue, Panel, SelectField, StatusBadge, TextField } from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { describeFailure } from "./SettingsScreen";

export const validateRouteQuery = (target: string, port: number, network: string): string | null => {
  if (!target.trim()) return "Enter a domain or IP address to trace.";
  if (target.trim().length > 253) return "Target must be at most 253 characters.";
  if (!/^[A-Za-z0-9._:\-\[\]:]+$/.test(target.trim())) return "Target contains unsupported characters.";
  if (!Number.isInteger(port) || port < 1 || port > 65535) return "Port must be between 1 and 65535.";
  if (!["tcp", "udp"].includes(network)) return "Network must be TCP or UDP.";
  return null;
};

export const describeTraceDecision = (trace: RouteTraceResponse): string =>
  trace.final_answer
    ? `Final ${trace.balancer ? "group" : "outbound"} ${trace.outbound} answered at generation ${trace.generation}`
    : `Rule #${(trace.rule ?? 0) + 1} matched ${trace.outbound} at the ${trace.stage} stage (generation ${trace.generation})`;

export interface RouteTesterScreenProps {
  initialTarget?: string;
  initialNetwork?: "tcp" | "udp";
  initialPort?: number;
  initialTrace?: RouteTraceResponse;
  initialError?: string;
}

export const RouteTesterScreen = ({
  initialTarget = "",
  initialNetwork = "tcp",
  initialPort = 443,
  initialTrace,
  initialError,
}: RouteTesterScreenProps) => {
  const { t } = useI18n();
  const [target, setTarget] = useState(initialTarget);
  const [network, setNetwork] = useState<"tcp" | "udp">(initialNetwork);
  const [port, setPort] = useState(initialPort);
  const [trace, setTrace] = useState<RouteTraceResponse | null>(initialTrace ?? null);
  const [error, setError] = useState<string | null>(initialError ?? null);
  const [busy, setBusy] = useState(false);
  const lastSelection = trace?.balancer?.last_selection;

  const run = async () => {
    const validation = validateRouteQuery(target, port, network);
    if (validation) {
      setError(validation);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const response = await networkApi.trace(target.trim(), network, port);
      setTrace(response);
    } catch (failure) {
      setError(describeFailure(failure));
      setTrace(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="route-tester-screen">
      {error && <ErrorBanner message={error} />}
      <Panel
        title={t("nav.routeTester")}
        shortcut="route-tester.form"
        description="Explain and trace how the active router would classify a domain or IP flow without sending traffic."
      >
        <form
          className="route-tester-form"
          onSubmit={(event) => {
            event.preventDefault();
            void run();
          }}
        >
          <TextField
            label="Destination domain or IP"
            shortcut="route-tester.target"
            ltr
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            placeholder="example.com or 203.0.113.10"
            required
          />
          <SelectField label="Network" shortcut="route-tester.network" value={network} onChange={(event) => setNetwork(event.target.value as "tcp" | "udp")}>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </SelectField>
          <TextField
            label="Port"
            shortcut="route-tester.port"
            type="number"
            min={1}
            max={65535}
            value={port}
            onChange={(event) => setPort(Number(event.target.value))}
          />
          <Button type="submit" variant="primary" shortcut="route-tester.run" loading={busy}>Trace route</Button>
        </form>
      </Panel>

      {!trace ? (
        <EmptyState
          title={error ? "Trace did not complete" : "No trace yet"}
          description="Enter a destination and port to see the matched rule, stage, outbound and evaluated rules."
        />
      ) : (
        <>
          <Panel
            title="Decision"
            shortcut="route-tester.decision"
            description={<TruncatedText text={describeTraceDecision(trace)} maxChars={110} />}
          >
            <dl className="connection-metrics__grid">
              <KeyValue label="Target">
                <span className="ui-code" dir="ltr">
                  <TruncatedText text={trace.target} maxChars={56} dir="ltr" />
                </span>
              </KeyValue>
              <KeyValue label="Flow"><span dir="ltr">{trace.network.toUpperCase()} :{trace.port}</span></KeyValue>
              <KeyValue label={trace.balancer ? "Outbound group" : "Outbound"}>
                <span className="route-tester-outbound" dir="ltr">
                  <TruncatedText text={trace.outbound} maxChars={64} dir="ltr" />
                </span>
              </KeyValue>
              {trace.balancer && (
                <KeyValue label={t(lastSelection?.outcome === "fallback" ? "balancers.last_fallback" : "balancers.last_member")}>
                  {lastSelection?.outcome === "unavailable"
                    ? t("balancers.last_unavailable")
                    : lastSelection?.outbound ?? t("balancers.no_selection")}
                </KeyValue>
              )}
              <KeyValue label="Matched rule">
                <span dir="ltr">{trace.rule === null ? "final" : `#${trace.rule + 1}`}</span>
              </KeyValue>
              <KeyValue label="Stage"><span>{trace.stage}</span></KeyValue>
              <KeyValue label="Generation"><span dir="ltr">{trace.generation}</span></KeyValue>
              <KeyValue label="Candidates"><span dir="ltr">{trace.candidates}</span></KeyValue>
              <KeyValue label="Rules checked"><span dir="ltr">{trace.rules_checked}</span></KeyValue>
            </dl>
          </Panel>
          <Panel title="Evaluated rules" shortcut="route-tester.rules" description="Rules the router tested in evaluation order.">
            {trace.matches.length === 0 ? (
              <p className="ui-field__hint">The final outbound answered without evaluating any rule.</p>
            ) : (
              <div className="log-table-wrap">
                <table className="log-table">
                  <caption className="ui-visually-hidden">Route trace matches</caption>
                  <thead>
                    <tr>
                      <th scope="col">Rule</th>
                      <th scope="col">Outbound</th>
                      <th scope="col">Stage</th>
                      <th scope="col">Result</th>
                    </tr>
                  </thead>
                  <tbody>
                    {trace.matches.map((matched, index) => (
                      <tr key={`${matched.rule}-${index}`}>
                        <td dir="ltr">#{matched.rule + 1}</td>
                        <td className="ui-code" dir="ltr">
                          <TruncatedText text={matched.outbound} maxChars={32} dir="ltr" />
                        </td>
                        <td>{matched.stage}</td>
                        <td>
                          <StatusBadge status={matched.result}
                            tone={matched.result === "hit" ? "success" : matched.result === "skipped" ? "neutral" : "warning"} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      )}
    </div>
  );
};
