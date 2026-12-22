import { createBackgroundTests } from "./backgroundTests";
import { routingApi, type OutboundTestRequest, type OutboundTestResponse } from "./daemonApi";

type Endpoint = Pick<OutboundTestRequest, "server" | "port">;

const checks = createBackgroundTests<Endpoint, OutboundTestResponse>(64);

// This check dials the TCP endpoint, independent of the outbound tag or protocol.
export const outboundTestKey = (server: string, port: number) => JSON.stringify([server, port]);

export const useOutboundTests = checks.useTests;

export const runOutboundTest = (server: string, port: number) =>
  checks.run(outboundTestKey(server, port), { server, port }, () =>
    routingApi.testOutbound({ server, port, timeout_secs: 5 }));

export const clearOutboundTest = (server: string, port: number) =>
  checks.clearFinished(outboundTestKey(server, port));
