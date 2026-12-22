import { Fragment, useState } from "react";
import { Badge, Button, StatusBadge } from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { ActionPopover } from "../components/ActionPopover";
import { routingApi, type OutboundTestResponse } from "../daemonApi";
import {
  OUTBOUND_KIND_OPTIONS,
  readOutboundFieldValue,
  readString,
  tlsModeOf,
  transportKindOf,
  type JsonObject,
} from "../profileConfig";
import {
  removeRoutingOutbound,
  routingOutboundUsage,
  routingOutbounds,
  routingGroupsUsingOutbound,
} from "../routingConfig";
import { describeFailure } from "./SettingsScreen";

interface RowTestState {
  result?: OutboundTestResponse;
  error?: string;
}

const TLS_LABELS: Record<string, string> = {
  none: "No TLS",
  tls: "TLS",
  reality: "REALITY",
};

const TRANSPORT_LABELS: Record<string, string> = {
  raw: "Raw TCP",
  xhttp: "XHTTP",
  ws: "WebSocket",
  grpc: "gRPC",
  httpupgrade: "HTTPUpgrade",
  http: "HTTP",
  quic: "QUIC",
};

const kindLabel = (kind: string): string =>
  OUTBOUND_KIND_OPTIONS.find((option) => option.value === kind)?.label ?? (kind || "Outbound");

const serverLabel = (outbound: JsonObject): string => {
  const server = readString(outbound.server).trim();
  const port = readOutboundFieldValue(outbound, "server_port").trim();
  if (!server && !port) return "";
  return (server || "server not set") + ":" + (port || "port not set");
};

export interface RoutingOutboundsTableProps {
  config: JsonObject;
  disabled: boolean;
  onEdit: (index: number) => void;
  onChange: (next: JsonObject) => void;
}

export const RoutingOutboundsTable = ({
  config,
  disabled,
  onEdit,
  onChange,
}: RoutingOutboundsTableProps) => {
  const [testingKey, setTestingKey] = useState<string | null>(null);
  const [tests, setTests] = useState<Record<string, RowTestState>>({});
  const outbounds = routingOutbounds(config);

  const testOutbound = async (outbound: JsonObject, key: string) => {
    const server = readString(outbound.server).trim();
    const port = Number(readOutboundFieldValue(outbound, "server_port").trim());
    if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
      setTests((current) => ({
        ...current,
        [key]: { error: "Set a server address and port between 1 and 65535 before testing." },
      }));
      return;
    }
    setTestingKey(key);
    setTests((current) => {
      const next = { ...current };
      delete next[key];
      return next;
    });
    try {
      const result = await routingApi.testOutbound({ server, port, timeout_secs: 5 });
      setTests((current) => ({ ...current, [key]: { result } }));
    } catch (failure) {
      setTests((current) => ({ ...current, [key]: { error: describeFailure(failure) } }));
    } finally {
      setTestingKey((current) => (current === key ? null : current));
    }
  };

  return (
    <div
      className="log-table-wrap routing-outbounds-table-wrap"
      role="region"
      aria-label="Configured outbounds"
      tabIndex={0}
    >
      <table className="routing-outbounds-table">
        <caption className="ui-visually-hidden">Configured outbounds</caption>
        <colgroup><col /><col /><col /><col /><col /><col className="routing-row-actions" /></colgroup>
        <thead>
          <tr>
            <th scope="col">Outbound</th>
            <th scope="col">Protocol</th>
            <th scope="col">Server</th>
            <th scope="col">Security &amp; transport</th>
            <th scope="col">Used by</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {outbounds.map((outbound, index) => {
            const tag = readString(outbound.tag);
            const kind = readString(outbound.type);
            const server = serverLabel(outbound);
            const usage = routingOutboundUsage(config, tag);
            const groups = routingGroupsUsingOutbound(config, tag);
            const key = String(index) + ":" + tag;
            const rowTest = tests[key];
            const serverAddress = readString(outbound.server).trim();
            const portText = readOutboundFieldValue(outbound, "server_port").trim();
            const canTest = Boolean(serverAddress) && Number(portText) >= 1 && Number(portText) <= 65535;
            const busy = testingKey === key;
            const shownRules = usage.ruleIndexes.slice(0, 4);
            return (
              <Fragment key={key}>
                <tr className="routing-outbound-row" data-outbound-index={index}>
                  <th scope="row" className="routing-outbound-row__tag-cell">
                    <span className="routing-outbound-row__tag">
                      <strong dir="ltr"><TruncatedText text={tag || "untagged outbound"} dir="ltr" /></strong>
                    </span>
                  </th>
                  <td><Badge tone="accent">{kindLabel(kind)}</Badge></td>
                  <td dir="ltr" className="routing-outbound-row__server">
                    {server ? <TruncatedText text={server} maxChars={36} dir="ltr" /> : <span className="ui-field__hint">Not set</span>}
                  </td>
                  <td>
                    <span className="routing-outbound-row__transport">
                      <Badge tone={tlsModeOf(outbound) === "none" ? "neutral" : "success"}>
                        {TLS_LABELS[tlsModeOf(outbound)] ?? "TLS"}
                      </Badge>
                      <Badge>{TRANSPORT_LABELS[transportKindOf(outbound)] ?? "Raw TCP"}</Badge>
                    </span>
                  </td>
                  <td>
                    {usage.isFinal || usage.ruleIndexes.length > 0 || groups.length > 0 ? (
                      <span className="routing-outbound-row__usage">
                        {shownRules.map((ruleIndex) => (
                          <Badge key={ruleIndex} tone="info">Rule #{ruleIndex + 1}</Badge>
                        ))}
                        {usage.ruleIndexes.length > shownRules.length && (
                          <span className="ui-field__hint">+{usage.ruleIndexes.length - shownRules.length} more rule(s)</span>
                        )}
                        {usage.isFinal && <Badge tone="success">Final fallback</Badge>}
                        {groups.map((group) => <Badge key={group}>Group {group}</Badge>)}
                      </span>
                    ) : (
                      <Badge tone="warning">Unused</Badge>
                    )}
                  </td>
                  <td>
                    <ActionPopover rowActions label={"Actions for outbound " + (tag || String(index + 1))}>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={disabled}
                        aria-label={"Edit outbound " + (tag || String(index + 1))}
                        onClick={() => onEdit(index)}
                      >
                        Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        loading={busy}
                        disabled={disabled || busy || !canTest}
                        aria-label={"Test outbound " + (tag || String(index + 1))}
                        onClick={() => void testOutbound(outbound, key)}
                      >
                        Test
                      </Button>
                      <Button
                        size="sm"
                        variant="danger"
                        disabled={disabled || groups.length > 0}
                        title={groups.length ? "Remove this outbound from its groups first." : undefined}
                        aria-label={"Remove outbound " + (tag || String(index + 1))}
                        onClick={() => onChange(removeRoutingOutbound(config, index))}
                      >
                        Remove
                      </Button>
                    </ActionPopover>
                  </td>
                </tr>
                {(busy || rowTest) && (
                  <tr className="routing-outbound-test-row" data-outbound-test-index={index}>
                    <td colSpan={6}>
                      <div
                        className="routing-outbound-test"
                        role="status"
                        aria-live="polite"
                        data-status={busy ? "pending" : rowTest?.error ? "error" : rowTest?.result?.status ?? "pending"}
                      >
                        {busy ? (
                          <span>Testing server {serverAddress || "address"}:{portText || "port"} from the daemon…</span>
                        ) : rowTest?.error ? (
                          <span className="routing-field-error">{rowTest.error}</span>
                        ) : rowTest?.result ? (
                          <>
                            <StatusBadge status={rowTest.result.status === "reachable" ? "Reachable" : "Failed"} />
                            <span dir="ltr">
                              {rowTest.result.latency_ms != null ? rowTest.result.latency_ms + " ms" : "no response time"}
                            </span>
                            <TruncatedText text={rowTest.result.detail} maxChars={150} />
                          </>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};
