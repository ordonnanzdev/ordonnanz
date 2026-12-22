import { describe, expect, it } from "vitest";
import {
  OUTBOUND_KIND_OPTIONS,
  cloneProfileConfig,
  editProfileJsonc,
  parseProfileJsonc,
  primaryOutbound,
  profileFormGroups,
  protocolFields,
  setOptionalNumber,
  setOptionalString,
  setOutboundKind,
  setTlsMode,
  setTransportKind,
  stringifyProfileConfig,
  tlsFields,
  tlsModeOf,
  transportFields,
  transportKindOf,
  withCurrentOption,
} from "./profileConfig";

const sample = String.raw`// comment with a string-like token "not a key"
{
  "config_version": 1,
  "note": "http://example.com // not a comment, /* nor this */",
  "outbounds": [
    {
      "type": "vless",
      "tag": "proxy",
      "server": "edge.example.com",
      "server_port": 443,
      "uuid": "00112233-4455-6677-8899-aabbccddeeff",
      "tls": {
        "server_name": "dl.google.com",
        "fingerprint": "chrome",
        "reality": {
          "public_key": "key",
          "short_id": "abcd",
          "spider_x": "/",
        },
      },
      "transport": { "type": "xhttp", "path": "/", "mode": "auto", },
    },
  ],
  "route": { "rules": [], "final": "proxy", },
}
`;

describe("profile config JSONC helpers and field metadata", () => {
  it("patches group edits into the JSONC draft without rewriting comments or expert values", () => {
    const source = `{
  // Keep the profile note
  "outbounds": [{"tag":"east"},{"tag":"west"}],
  "route": {
    "final_balancer": "pool",
    "balancers": [
      // Region group
      { "tag": "pool", "members": ["east"], "strategy": "round_robin" },
    ],
  },
  "expert": {"pattern": "literal, }", "value": 9007199254740993}
}`;
    const draft = parseProfileJsonc(source);
    const route = draft.route as { balancers: { members: string[]; fallback?: string }[] };
    route.balancers[0].members.push("west");
    route.balancers[0].fallback = "east";
    const result = editProfileJsonc(source, draft);
    expect(result).toContain("// Keep the profile note");
    expect(result).toContain("// Region group");
    expect(result).toContain('"expert": {"pattern": "literal, }", "value": 9007199254740993}');
    expect(parseProfileJsonc(result)).toEqual(draft);
    expect(editProfileJsonc(result, draft)).toBe(result);
  });

  it("keeps commented members from being removed or reordered visually", () => {
    const source = `{"outbounds":[
      {"tag":"east", /* important: private path */ "type":"vless"},
      {"tag":"west","type":"vless"}
    ]}`;
    const draft = parseProfileJsonc(source);
    const outbounds = draft.outbounds as unknown[];
    expect(() => editProfileJsonc(source, { outbounds: outbounds.slice(1) })).toThrow(/comment/i);
    expect(() => editProfileJsonc(source, { outbounds: [...outbounds].reverse() })).toThrow(/comment/i);
    expect(editProfileJsonc("\uFEFF" + source, draft)).toBe("\uFEFF" + source);
  });

  it("parses JSONC comments and trailing commas without corrupting strings", () => {
    const config = parseProfileJsonc(sample);
    expect(config.config_version).toBe(1);
    expect(config.note).toBe("http://example.com // not a comment, /* nor this */");
    const outbound = primaryOutbound(config);
    expect(outbound?.type).toBe("vless");
    expect(outbound?.server).toBe("edge.example.com");
    const tls = outbound?.tls as Record<string, unknown>;
    expect((tls.reality as Record<string, unknown>).short_id).toBe("abcd");
    expect(() => parseProfileJsonc("{ // broken")).toThrow(/could not be parsed/i);
    expect(() => parseProfileJsonc("[]")).toThrow(/must be a JSON object/i);
  });

  it("serializes clean JSON and clones without sharing nested objects", () => {
    const config = parseProfileJsonc(sample);
    const clone = cloneProfileConfig(config);
    const outbound = primaryOutbound(clone) as Record<string, unknown>;
    outbound.server = "changed.example.com";
    expect(primaryOutbound(config)?.server).toBe("edge.example.com");
    const text = stringifyProfileConfig(clone);
    expect(text.endsWith("\n")).toBe(true);
    expect(parseProfileJsonc(text).outbounds).toHaveLength(1);
  });

  it("shows protocol-specific fields and selectable options with descriptions", () => {
    const vless = { type: "vless", tag: "proxy", uuid: "uuid" };
    expect(protocolFields("vless", vless).map((field) => field.key)).toEqual(["uuid", "flow", "packet_encoding", "encryption"]);
    const vlessEncryption = protocolFields("vless", vless).find((field) => field.key === "encryption");
    expect(vlessEncryption?.kind).toBe("text");
    expect(vlessEncryption?.placeholder).toContain("mlkem768x25519plus.native.1rtt.");
    expect(protocolFields("vmess", { type: "vmess" }).map((field) => field.key)).toEqual(["uuid", "encryption"]);
    expect(protocolFields("trojan", { type: "trojan" }).map((field) => field.key)).toEqual(["password"]);
    expect(protocolFields("shadowsocks", { type: "shadowsocks" }).map((field) => field.key)).toEqual(["method", "password"]);
    expect(protocolFields("hysteria2", { type: "hysteria2", obfs: "salamander" }).map((field) => field.key)).toEqual(["password", "obfs", "obfs_password"]);
    expect(protocolFields("hysteria2", { type: "hysteria2" }).map((field) => field.key)).toEqual(["password", "obfs"]);
    expect(protocolFields("wireguard", { type: "wireguard" }).map((field) => field.key)).toEqual(["private_key", "peer_public_key"]);
    for (const kind of ["socks", "http"]) {
      expect(protocolFields(kind, { type: kind }).map((field) => field.key)).toEqual(["username", "password"]);
    }
    for (const option of OUTBOUND_KIND_OPTIONS) {
      expect(option.label.length).toBeGreaterThan(0);
      expect(option.description?.length).toBeGreaterThan(0);
    }
    const groups = profileFormGroups({ outbounds: [vless], route: { final: "proxy" }, log: { level: "info" } });
    expect(groups.map((group) => group.title)).toEqual(["Server and protocol", "TLS and REALITY", "Transport", "Routing and logging"]);
    for (const group of groups) {
      expect(group.fields.every((field) => field.description.length > 10)).toBe(true);
      for (const field of group.fields) {
        if (field.kind === "select") {
          expect(field.options?.length ?? 0).toBeGreaterThan(0);
          expect(field.options?.every((option) => Boolean(option.label))).toBe(true);
        }
      }
    }
  });

  it("switches TLS and transport modes while keeping compatible fields", () => {
    const outbound: Record<string, unknown> = { type: "vless", tag: "proxy" };
    expect(tlsModeOf(outbound)).toBe("none");
    expect(tlsFields(outbound).map((field) => field.key)).toEqual(["security"]);
    setTlsMode(outbound, "tls");
    expect(tlsModeOf(outbound)).toBe("tls");
    expect(tlsFields(outbound).map((field) => field.key)).toEqual(["security", "server_name", "fingerprint"]);
    setOptionalString(outbound.tls as Record<string, unknown>, "server_name", "dl.google.com");
    setTlsMode(outbound, "reality");
    expect(tlsModeOf(outbound)).toBe("reality");
    expect(tlsFields(outbound).map((field) => field.key)).toEqual(["security", "server_name", "fingerprint", "public_key", "short_id", "spider_x", "pqv"]);
    expect((outbound.tls as Record<string, unknown>).server_name).toBe("dl.google.com");
    setTlsMode(outbound, "none");
    expect(outbound.tls).toBeUndefined();

    expect(transportKindOf(outbound)).toBe("raw");
    expect(transportFields(outbound).map((field) => field.key)).toEqual(["transport_type"]);
    setTransportKind(outbound, "xhttp");
    expect(transportKindOf(outbound)).toBe("xhttp");
    expect(transportFields(outbound).map((field) => field.key)).toEqual(["transport_type", "path", "host", "mode", "x_padding_bytes"]);
    setTransportKind(outbound, "ws");
    expect(transportFields(outbound).map((field) => field.key)).toEqual(["transport_type", "path", "host"]);
    setTransportKind(outbound, "raw");
    expect(outbound.transport).toBeUndefined();
  });

  it("cleans protocol-specific credentials when the protocol type changes", () => {
    const outbound: Record<string, unknown> = {
      type: "vless",
      tag: "proxy",
      uuid: "uuid",
      flow: "xtls-rprx-vision",
      encryption: "none",
      password: "old",
      unknown_extension: "keep",
    };
    setOutboundKind(outbound, "trojan");
    expect(outbound.type).toBe("trojan");
    expect(outbound.uuid).toBeUndefined();
    expect(outbound.flow).toBeUndefined();
    expect(outbound.encryption).toBeUndefined();
    expect(outbound.password).toBe("old");
    expect(outbound.unknown_extension).toBe("keep");
    setOutboundKind(outbound, "shadowsocks");
    expect(outbound.method).toBeUndefined();
    expect(outbound.password).toBe("old");
  });

  it("keeps unknown current select values and optional field edits", () => {
    expect(withCurrentOption([{ value: "chrome", label: "Chrome" }], "firefox").map((option) => option.value)).toEqual(["chrome", "firefox"]);
    expect(withCurrentOption([{ value: "chrome", label: "Chrome" }], "chrome")).toHaveLength(1);
    const target: Record<string, unknown> = {};
    setOptionalString(target, "server_name", "  dl.google.com  ");
    setOptionalNumber(target, "server_port", "443");
    expect(target).toEqual({ server_name: "dl.google.com", server_port: 443 });
    setOptionalString(target, "server_name", " ");
    setOptionalNumber(target, "server_port", "");
    expect(target).toEqual({});
  });
});
