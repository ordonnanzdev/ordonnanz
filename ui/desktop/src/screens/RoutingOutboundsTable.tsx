import { Fragment } from "react";
import { Badge, Button, StatusBadge } from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { ActionPopover } from "../components/ActionPopover";
import { Icon } from "../components/Icon";
import { clearOutboundTest, outboundTestKey, runOutboundTest, useOutboundTests } from "../outboundTests";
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
  const tests = useOutboundTests();
  const outbounds = routingOutbounds(config);

  return (
    <div
      className="log-table-wrap routing-outbounds-table-wrap"
      role="region"
      aria-label="Configured outbounds"
      tabIndex={0}
    >
      <table className="ui-table routing-outbounds-table">
        <caption className="ui-visually-hidden">Configured outbounds</caption>
        <colgroup><col /><col /><col /><col /><col /><col className="routing-row-actions" /></colgroup>
        <thead>
          <tr>
            <th scope="col">Outbound</th>
            <th scope="col">Protocol</th>
            <th scope="col">Server</th>
            <th scope="col">Security &amp; transport</th>
            <th scope="col">Used by</th>
            <th scope="col" className="ui-cell-actions">Actions</th>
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
            const serverAddress = readString(outbound.server).trim();
            const port = Number(readOutboundFieldValue(outbound, "server_port").trim());
            const canTest = Boolean(serverAddress) && Number.isInteger(port) && port >= 1 && port <= 65535;
            const rowTest = canTest ? tests.get(outboundTestKey(serverAddress, port)) : undefined;
            const busy = rowTest?.running === true;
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
                  <td className="ui-cell-actions">
                    <ActionPopover rowActions label={"Actions for outbound " + (tag || String(index + 1))}>
                      <Button
                        size="sm"
                        variant="secondary"
                        icon={<Icon name="pencil" size={15} />}
                        disabled={disabled}
                        aria-label={"Edit outbound " + (tag || String(index + 1))}
                        onClick={() => onEdit(index)}
                      >
                        Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        icon={<Icon name="activity" size={15} />}
                        loading={busy}
                        disabled={disabled || busy || !canTest}
                        aria-label={"Test outbound " + (tag || String(index + 1))}
                        onClick={() => void runOutboundTest(serverAddress, port)}
                      >
                        Test
                      </Button>
                      {rowTest && !busy && <Button size="sm"
                        icon={<Icon name="refresh" size={15} />}
                        aria-label={"Clear test result for outbound " + (tag || String(index + 1))}
                        onClick={() => clearOutboundTest(serverAddress, port)}>Clear test result</Button>}
                      <hr className="ui-action-popover__separator" role="separator" />
                      <Button
                        size="sm"
                        variant="danger"
                        icon={<Icon name="trash" size={15} />}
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
                {rowTest && (
                  <tr className="routing-outbound-test-row" data-outbound-test-index={index}>
                    <td colSpan={6}>
                      <div
                        className="routing-outbound-test"
                        role="status"
                        aria-live="polite"
                        data-status={busy ? "pending" : rowTest.error ? "error" : rowTest.result?.status ?? "pending"}
                      >
                        {busy ? (
                          <span>Testing server <bdi>{serverAddress}:{port}</bdi> in the background…</span>
                        ) : rowTest.error ? (
                          <span className="routing-field-error">{rowTest.error}</span>
                        ) : rowTest.result ? (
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
