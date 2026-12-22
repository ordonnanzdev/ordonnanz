/** Parse and edit profile JSONC documents for the desktop profile form.
 *
 * The normal editor works on a plain object while the advanced editor keeps the original
 * JSONC text. Cross-mode switching validates the text once so malformed JSON never lands
 * in the form.
 */

import {
  applyEdits, findNodeAtLocation, getNodeValue, modify, parseTree, printParseErrorCode, visit,
  type JSONPath, type ParseError,
} from "jsonc-parser";

export type JsonObject = Record<string, unknown>;

export interface ProfileFieldOption {
  value: string;
  label: string;
  description?: string;
}

export interface ProfileFieldMeta {
  key: string;
  label: string;
  description: string;
  kind: "text" | "number" | "select" | "password";
  ltr?: boolean;
  placeholder?: string;
  options?: ProfileFieldOption[];
}

export interface FieldGroup {
  title: string;
  description?: string;
  fields: ProfileFieldMeta[];
}

/** Parse a JSONC profile document into the object the normal editor edits. */
export const parseProfileJsonc = (source: string): JsonObject => {
  const errors: ParseError[] = [];
  const tree = parseTree(source.replace(/^\uFEFF/, ""), errors, { allowTrailingComma: true });
  if (errors.length) {
    throw new Error("Profile JSON could not be parsed: " + printParseErrorCode(errors[0].error));
  }
  if (tree?.type !== "object") throw new Error("Profile configuration must be a JSON object.");
  return getNodeValue(tree) as JsonObject;
};

const equalJson = (before: unknown, after: unknown): boolean => {
  if (before === after) return true;
  if (Array.isArray(before) && Array.isArray(after)) {
    return before.length === after.length && before.every((entry, index) => equalJson(entry, after[index]));
  }
  const previous = asObject(before);
  const next = asObject(after);
  if (!previous || !next) return false;
  const keys = Object.keys(previous);
  return keys.length === Object.keys(next).length &&
    keys.every((key) => Object.hasOwn(next, key) && equalJson(previous[key], next[key]));
};

const jsoncComments = (source: string): string[] => {
  const comments: string[] = [];
  visit(source, {
    onComment: (offset, length) => { comments.push(source.slice(offset, offset + length)); },
  }, { allowTrailingComma: true });
  return comments;
};

/** Apply visual edits to the current source, preserving comments and untouched fields. */
export const editProfileJsonc = (source: string, nextConfig: JsonObject): string => {
  const previous = parseProfileJsonc(source);
  const next = cloneProfileConfig(nextConfig);
  const bom = source.startsWith("\uFEFF") ? "\uFEFF" : "";
  let result = source.slice(bom.length);
  const comments = jsoncComments(result);
  const tree = comments.length ? parseTree(result) : undefined;
  const commentError = "This change would remove or move a comment. Edit that section in Advanced JSON to keep the draft intact.";
  const indent = result.match(/^([ \t]+)"/m)?.[1] ?? "  ";
  const formattingOptions = {
    insertSpaces: !indent.includes("\t"),
    tabSize: indent.includes("\t") ? 2 : indent.length,
    eol: result.includes("\r\n") ? "\r\n" : "\n",
  };
  const write = (path: JSONPath, value: unknown, isArrayInsertion = false) => {
    result = applyEdits(result, modify(result, path, value, { formattingOptions, isArrayInsertion }));
  };
  const update = (path: JSONPath, before: unknown, after: unknown) => {
    if (equalJson(before, after)) return;
    if (Array.isArray(before) && Array.isArray(after)) {
      let start = 0;
      let oldEnd = before.length;
      let newEnd = after.length;
      while (start < oldEnd && start < newEnd && equalJson(before[start], after[start])) start += 1;
      while (start < oldEnd && start < newEnd && equalJson(before[oldEnd - 1], after[newEnd - 1])) {
        oldEnd -= 1;
        newEnd -= 1;
      }
      if (oldEnd === newEnd) {
        const node = tree && findNodeAtLocation(tree, path);
        if (node && jsoncComments(source.slice(bom.length + node.offset, bom.length + node.offset + node.length)).length) {
          const previousEntries = new Set(before.slice(start, oldEnd).map((entry) => JSON.stringify(entry)));
          if (after.slice(start, newEnd).some((entry, index) =>
            !equalJson(entry, before[start + index]) && previousEntries.has(JSON.stringify(entry)))) {
            throw new Error(commentError);
          }
        }
        for (let index = start; index < newEnd; index += 1) update([...path, index], before[index], after[index]);
      } else {
        for (let index = oldEnd - 1; index >= start; index -= 1) write([...path, index], undefined);
        for (let index = start; index < newEnd; index += 1) write([...path, index], after[index], true);
      }
      return;
    }
    const previousObject = asObject(before);
    const nextObject = asObject(after);
    if (previousObject && nextObject) {
      for (const key of Object.keys(previousObject)) {
        if (!Object.hasOwn(nextObject, key)) write([...path, key], undefined);
      }
      for (const key of Object.keys(nextObject)) {
        update([...path, key], Object.hasOwn(previousObject, key) ? previousObject[key] : undefined, nextObject[key]);
      }
      return;
    }
    write(path, after);
  };
  try {
    update([], previous, next);
    if (!equalJson(parseProfileJsonc(result), next)) throw new Error();
  } catch (failure) {
    if (failure instanceof Error && failure.message === commentError) throw failure;
    throw new Error("This change could not be applied to the JSONC draft. Edit that section in Advanced JSON.");
  }
  if (!equalJson(comments, jsoncComments(result))) {
    throw new Error(commentError);
  }
  return bom + result;
};

/** Serialize a profile object in the canonical pretty-printed form. */
export const stringifyProfileConfig = (config: JsonObject): string =>
  JSON.stringify(config, null, 2) + "\n";

export const cloneProfileConfig = (config: JsonObject): JsonObject =>
  JSON.parse(JSON.stringify(config)) as JsonObject;

export const asObject = (value: unknown): JsonObject | null =>
  value && typeof value === "object" && !Array.isArray(value)
    ? (value as JsonObject)
    : null;

export const asObjectArray = (value: unknown): JsonObject[] =>
  Array.isArray(value)
    ? value.filter((item): item is JsonObject => Boolean(item) && typeof item === "object" && !Array.isArray(item))
    : [];

export const readString = (value: unknown): string =>
  typeof value === "string" ? value : "";

export const readNumber = (value: unknown): number | null =>
  typeof value === "number" && Number.isFinite(value) ? value : null;

export const OUTBOUND_KIND_OPTIONS: ProfileFieldOption[] = [
  { value: "vless", label: "VLESS", description: "VLESS proxy protocol; supports REALITY, Vision and XHTTP." },
  { value: "vmess", label: "VMess", description: "VMess with AEAD authentication." },
  { value: "trojan", label: "Trojan", description: "Trojan proxy protocol that looks like HTTPS." },
  { value: "shadowsocks", label: "Shadowsocks 2022", description: "Shadowsocks 2022 with a modern AEAD cipher." },
  { value: "hysteria2", label: "Hysteria 2", description: "Hysteria 2 over QUIC." },
  { value: "wireguard", label: "WireGuard", description: "WireGuard VPN tunnel." },
  { value: "tuic", label: "TUIC", description: "TUIC proxy protocol over QUIC." },
  { value: "anytls", label: "AnyTLS", description: "AnyTLS proxy protocol with TLS padding." },
  { value: "socks", label: "SOCKS5 upstream", description: "Forward through another SOCKS5 proxy." },
  { value: "http", label: "HTTP CONNECT upstream", description: "Forward through another HTTP proxy." },
];

export const TRANSPORT_KIND_OPTIONS: ProfileFieldOption[] = [
  { value: "raw", label: "Raw TCP", description: "Plain TCP stream with no extra transport framing." },
  { value: "xhttp", label: "XHTTP", description: "HTTP-based transport commonly paired with REALITY." },
  { value: "ws", label: "WebSocket", description: "WebSocket connection upgrade transport." },
  { value: "grpc", label: "gRPC", description: "gRPC stream transport." },
  { value: "httpupgrade", label: "HTTPUpgrade", description: "HTTP upgrade transport." },
  { value: "http", label: "HTTP", description: "HTTP/2 or HTTP/1.1 request transport." },
  { value: "quic", label: "QUIC", description: "QUIC datagram transport." },
];

export const TLS_MODE_OPTIONS: ProfileFieldOption[] = [
  { value: "none", label: "None", description: "No transport encryption. Use only when your provider says so." },
  { value: "tls", label: "TLS", description: "Standard TLS with certificate validation." },
  { value: "reality", label: "REALITY", description: "REALITY handshake with a server public key and short ID." },
];

export const TLS_FINGERPRINT_OPTIONS: ProfileFieldOption[] = [
  { value: "chrome", label: "Chrome", description: "Chrome-like TLS handshake; the most common choice." },
  { value: "firefox", label: "Firefox", description: "Firefox-like TLS handshake." },
  { value: "safari", label: "Safari", description: "Safari-like TLS handshake." },
];

export const VLESS_FLOW_OPTIONS: ProfileFieldOption[] = [
  { value: "", label: "None (plain stream)", description: "No Vision flow; use this for XHTTP and most profiles." },
  { value: "xtls-rprx-vision", label: "Vision (xtls-rprx-vision)", description: "Requires raw TCP transport and a server that supports Vision." },
  { value: "xtls-rprx-vision-udp443", label: "Vision with UDP port 443", description: "Allows traffic such as QUIC when the server also permits it." },
];

const VLESS_PACKET_ENCODINGS: ProfileFieldOption[] = [
  { value: "", label: "Automatic", description: "Uses XUDP for Vision and ordinary UDP forwarding for other VLESS profiles." },
  { value: "xudp", label: "XUDP", description: "Carries UDP when your server supports XUDP." },
  { value: "length-prefixed", label: "Ordinary VLESS UDP", description: "Use for servers that expect a standard VLESS UDP association." },
  { value: "disabled", label: "Disabled", description: "Use this profile for TCP traffic only." },
];

export const SHADOWSOCKS_METHOD_OPTIONS: ProfileFieldOption[] = [
  { value: "2022-blake3-aes-128-gcm", label: "2022-blake3-aes-128-gcm", description: "AES-128-GCM Shadowsocks 2022 method." },
  { value: "2022-blake3-aes-256-gcm", label: "2022-blake3-aes-256-gcm", description: "AES-256-GCM Shadowsocks 2022 method." },
  { value: "2022-blake3-chacha20-poly1305", label: "2022-blake3-chacha20-poly1305", description: "ChaCha20-Poly1305 Shadowsocks 2022 method." },
];

const VMESS_ENCRYPTION_OPTIONS: ProfileFieldOption[] = [
  { value: "aes-128-gcm", label: "AES-128-GCM", description: "Default authenticated cipher for VMess." },
  { value: "chacha20-poly1305", label: "ChaCha20-Poly1305", description: "Choose this when your provider specifies it." },
];

export const HYSTERIA2_OBFS_OPTIONS: ProfileFieldOption[] = [
  { value: "", label: "None", description: "No obfuscation." },
  { value: "salamander", label: "Salamander", description: "Obfuscate QUIC packets with a shared secret." },
];

export const XHTTP_MODE_OPTIONS: ProfileFieldOption[] = [
  { value: "auto", label: "Auto", description: "Resolve automatically; uses stream-one under REALITY." },
  { value: "stream-one", label: "stream-one", description: "One request carries both upload and download." },
  { value: "stream-up", label: "stream-up", description: "Stream upload with a separate download stream." },
  { value: "packet-up", label: "packet-up", description: "Upload packets over separate requests." },
];

export const LOG_LEVEL_OPTIONS: ProfileFieldOption[] = [
  { value: "trace", label: "trace", description: "Every frame and decision; for single-flow debugging only." },
  { value: "debug", label: "debug", description: "Diagnostics useful while developing a profile." },
  { value: "info", label: "info", description: "Default operator level." },
  { value: "warn", label: "warn", description: "Only recoverable problems." },
  { value: "error", label: "error", description: "Only failures." },
];

export const withCurrentOption = (
  options: ProfileFieldOption[],
  current: string,
  labelPrefix = "Current",
): ProfileFieldOption[] => {
  if (!current || options.some((option) => option.value === current)) return options;
  return [...options, { value: current, label: labelPrefix + ": " + current, description: "Value kept from the current profile." }];
};

export const primaryOutboundIndex = (config: JsonObject): number => {
  const outbounds = asObjectArray(config.outbounds);
  if (outbounds.length === 0) return -1;
  const finalTag = readString(asObject(config.route)?.final);
  if (finalTag) {
    const matched = outbounds.findIndex((outbound) => readString(outbound.tag) === finalTag);
    if (matched >= 0) return matched;
  }
  const vless = outbounds.findIndex((outbound) => readString(outbound.type) === "vless");
  return vless >= 0 ? vless : 0;
};

export const primaryOutbound = (config: JsonObject): JsonObject | null => {
  const index = primaryOutboundIndex(config);
  if (index < 0) return null;
  return asObjectArray(config.outbounds)[index] ?? null;
};

export const outboundTagOptions = (config: JsonObject): ProfileFieldOption[] => {
  const tags = asObjectArray(config.outbounds)
    .map((outbound) => readString(outbound.tag))
    .filter(Boolean)
    .map((tag) => ({ value: tag, label: tag, description: "Route unmatched traffic through outbound " + tag + "." }));
  return [
    { value: "", label: "Not set (use routing default)", description: "No default outbound is set; choose the profile's outbound so unmatched traffic has a clear destination." },
    ...tags,
    { value: "direct", label: "direct", description: "Leave unmatched traffic outside the tunnel." },
    { value: "reject", label: "reject", description: "Drop unmatched traffic." },
  ];
};

export type TlsMode = "none" | "tls" | "reality";
export type TransportSelection = "raw" | "xhttp" | "ws" | "grpc" | "httpupgrade" | "http" | "quic";

export const tlsModeOf = (outbound: JsonObject): TlsMode => {
  const tls = asObject(outbound.tls);
  if (!tls) return "none";
  return asObject(tls.reality) ? "reality" : "tls";
};

export const transportKindOf = (outbound: JsonObject): TransportSelection => {
  const transport = asObject(outbound.transport);
  const kind = readString(transport?.type);
  return (TRANSPORT_KIND_OPTIONS.some((option) => option.value === kind) ? kind : "raw") as TransportSelection;
};

export const setTlsMode = (outbound: JsonObject, mode: TlsMode): void => {
  if (mode === "none") {
    delete outbound.tls;
    return;
  }
  const existing = asObject(outbound.tls);
  const tls: JsonObject = existing ? { ...existing } : {};
  if (mode === "reality") {
    const reality = asObject(tls.reality);
    tls.reality = reality ? { ...reality } : {};
  } else {
    delete tls.reality;
  }
  outbound.tls = tls;
};

export const setTransportKind = (outbound: JsonObject, kind: TransportSelection): void => {
  if (kind === "raw") {
    delete outbound.transport;
    return;
  }
  const existing = asObject(outbound.transport);
  const transport: JsonObject = existing ? { ...existing } : {};
  transport.type = kind;
  outbound.transport = transport;
};

export const setOptionalString = (target: JsonObject, key: string, value: string): void => {
  const trimmed = value.trim();
  if (trimmed === "") {
    delete target[key];
  } else {
    target[key] = trimmed;
  }
};

export const setOptionalNumber = (target: JsonObject, key: string, value: string): void => {
  const trimmed = value.trim();
  if (trimmed === "") {
    delete target[key];
    return;
  }
  const parsed = Number(trimmed);
  if (Number.isFinite(parsed)) target[key] = Math.trunc(parsed);
};

const field = (
  key: string,
  label: string,
  description: string,
  kind: ProfileFieldMeta["kind"] = "text",
  extra: Partial<ProfileFieldMeta> = {},
): ProfileFieldMeta => ({ key, label, description, kind, ...extra });

export const outboundBaseFields = (): ProfileFieldMeta[] => [
  field(
    "type",
    "Protocol type",
    "Protocol used to reach the server. Pick the same type as your profile; each type shows only the fields it needs.",
    "select",
    { options: OUTBOUND_KIND_OPTIONS },
  ),
  field(
    "tag",
    "Outbound tag",
    "Internal name that routing rules use for this outbound. Keep the default unless your routing rules reference another name.",
  ),
  field(
    "server",
    "Server address",
    "Server hostname or IP address exactly as provided by your provider.",
    "text",
    { ltr: true, placeholder: "edge.example.com" },
  ),
  field(
    "server_port",
    "Port",
    "Server port. Most TLS-based servers use 443.",
    "number",
    { placeholder: "443" },
  ),
  field(
    "detour",
    "Dial through outbound",
    "Optional outbound tag this connection is dialed through. Leave empty unless your provider requires a detour chain.",
  ),
];

const PROTOCOL_FIELD_KEYS: Record<string, string[]> = {
  vless: ["uuid", "flow", "packet_encoding", "encryption"],
  vmess: ["uuid", "encryption"],
  trojan: ["password"],
  shadowsocks: ["method", "password"],
  hysteria2: ["password", "obfs", "obfs_password"],
  wireguard: ["private_key", "peer_public_key"],
  tuic: ["uuid", "password"],
  anytls: ["password"],
  socks: ["username", "password"],
  http: ["username", "password"],
};

const streamProtocols = new Set(["vless", "vmess", "trojan"]);
const securityProtocols = new Set([...streamProtocols, "hysteria2", "tuic", "anytls", "http"]);

export const setOutboundKind = (outbound: JsonObject, kind: string): void => {
  const previous = readString(outbound.type);
  outbound.type = kind;
  const keep = PROTOCOL_FIELD_KEYS[kind];
  if (!keep) return;
  if (!streamProtocols.has(kind)) delete outbound.transport;
  if (!securityProtocols.has(kind)) delete outbound.tls;
  if (previous !== kind && (previous === "vless" || previous === "vmess")) {
    delete outbound.encryption;
  }
  const keepSet = new Set(keep);
  for (const keys of Object.values(PROTOCOL_FIELD_KEYS)) {
    for (const key of keys) {
      if (!keepSet.has(key)) delete outbound[key];
    }
  }
};

export const protocolFields = (kind: string, outbound: JsonObject): ProfileFieldMeta[] => {
  switch (kind) {
    case "vless":
      return [
        field("uuid", "UUID", "VLESS user ID from your provider. Treat it like a password.", "password", { ltr: true, placeholder: "00112233-4455-6677-8899-aabbccddeeff" }),
        field("flow", "Flow", "VLESS flow option. Choose Vision only when your server requires it and the transport is raw TCP; otherwise keep it off.", "select", { options: VLESS_FLOW_OPTIONS }),
        field("packet_encoding", "UDP forwarding", "Keep Automatic unless your provider specifies a UDP mode. A server may restrict UDP even when the profile allows it.", "select", { options: VLESS_PACKET_ENCODINGS }),
        field("encryption", "VLESS Encryption", "Leave this blank unless your provider gives you a native 1-RTT value. Paste the entire value, including the public key, and leave Flow unset.", "text", { ltr: true, placeholder: "mlkem768x25519plus.native.1rtt.…" }),
      ];
    case "vmess":
      return [
        field("uuid", "UUID", "VMess user ID from your provider. Treat it like a password.", "password", { ltr: true, placeholder: "00112233-4455-6677-8899-aabbccddeeff" }),
        field("encryption", "Body cipher", "AES-128-GCM is used when this field is left unset. Use the cipher specified by your provider.", "select", { options: VMESS_ENCRYPTION_OPTIONS }),
      ];
    case "trojan":
      return [
        field("password", "Password", "Trojan password from your provider. It is stored in the profile and never written to logs.", "password", { ltr: true }),
      ];
    case "shadowsocks":
      return [
        field("method", "Cipher method", "Shadowsocks 2022 cipher. Use the exact method from your provider.", "select", { options: SHADOWSOCKS_METHOD_OPTIONS }),
        field("password", "Password", "Shadowsocks 2022 password from your provider.", "password", { ltr: true }),
      ];
    case "hysteria2": {
      const obfs = readString(outbound.obfs);
      const fields = [
        field("password", "Password", "Hysteria 2 authentication password from your provider.", "password", { ltr: true }),
        field("obfs", "Obfuscation", "A profile can store Salamander settings. The desktop core connects to Hysteria 2 servers with obfuscation set to None.", "select", { options: HYSTERIA2_OBFS_OPTIONS }),
      ];
      if (obfs === "salamander") {
        fields.push(field("obfs_password", "Obfuscation password", "Shared secret for Salamander obfuscation; ask your provider for this value.", "password", { ltr: true }));
      }
      return fields;
    }
    case "wireguard":
      return [
        field("private_key", "Private key", "WireGuard private key for this device. Keep it secret.", "password", { ltr: true }),
        field("peer_public_key", "Peer public key", "WireGuard public key of the server peer.", "text", { ltr: true }),
      ];
    case "tuic":
      return [
        field("uuid", "UUID", "TUIC user ID from your provider.", "password", { ltr: true }),
        field("password", "Password", "TUIC password from your provider.", "password", { ltr: true }),
      ];
    case "anytls":
      return [field("password", "Password", "AnyTLS password from your provider.", "password", { ltr: true })];
    case "socks":
    case "http":
      return [
        field("username", "Username", "Optional username supplied by the upstream proxy.", "text", { ltr: true }),
        field("password", "Password", "Optional password for the upstream proxy.", "password", { ltr: true }),
      ];
    default:
      return [];
  }
};

export const tlsFields = (outbound: JsonObject): ProfileFieldMeta[] => {
  const mode = tlsModeOf(outbound);
  const fields = [
    field(
      "security",
      "Transport security",
      "Encryption around the connection. REALITY is required by many VLESS profiles; TLS validates a certificate; None sends traffic without TLS.",
      "select",
      { options: TLS_MODE_OPTIONS },
    ),
  ];
  if (mode === "none") return fields;
  const fingerprintOptions = outbound.type === "vless"
    ? [...TLS_FINGERPRINT_OPTIONS, { value: "random", label: "Random browser", description: "The core picks a supported browser profile and reuses it until restart." }]
    : TLS_FINGERPRINT_OPTIONS;
  fields.push(
    field("server_name", "SNI / server name", "Server name sent during the TLS handshake and used for certificate checks. Required for TLS and REALITY.", "text", { ltr: true, placeholder: "dl.google.com" }),
    field("fingerprint", "TLS fingerprint", "Browser-like handshake shape. Match your provider's recommendation; Chrome is most common.", "select", { options: fingerprintOptions }),
  );
  if (mode === "reality") {
    fields.push(
      field("public_key", "REALITY public key", "Server public key (pbk) from your provider, base64url encoded.", "text", { ltr: true }),
      field("short_id", "REALITY short ID", "Short identifier (sid) from your provider, hex encoded.", "text", { ltr: true }),
      field("spider_x", "Spider path", "Spider X path (spx), usually /.", "text", { ltr: true, placeholder: "/" }),
      field("pqv", "Post-quantum verification value", "Optional pqv value from your provider. It is carried in the handshake and never ignored.", "text", { ltr: true }),
    );
  }
  return fields;
};

export const transportFields = (outbound: JsonObject): ProfileFieldMeta[] => {
  const kind = transportKindOf(outbound);
  const fields = [
    field(
      "transport_type",
      "Transport",
      "Stream transport that carries the protocol. Keep Raw TCP unless your share link or provider includes XHTTP or another transport.",
      "select",
      { options: TRANSPORT_KIND_OPTIONS },
    ),
  ];
  if (kind === "raw") return fields;
  fields.push(
    field("path", "Path", "HTTP path used by the transport, for example /.", "text", { ltr: true, placeholder: "/" }),
    field("host", "Host header", "Host header or virtual host expected by the server, when the transport uses one.", "text", { ltr: true }),
  );
  if (kind === "xhttp") {
    fields.push(
      field("mode", "XHTTP mode", "XHTTP operating mode. Auto is recommended; under REALITY it resolves to stream-one.", "select", { options: XHTTP_MODE_OPTIONS }),
      field("x_padding_bytes", "Padding range", "Padding size range for XHTTP requests, for example 100-1000.", "text", { ltr: true, placeholder: "100-1000" }),
    );
  }
  return fields;
};

export const readOutboundFieldValue = (outbound: JsonObject, key: string): string => {
  if (key === "server_port") {
    const port = readNumber(outbound.server_port);
    return port === null ? "" : String(port);
  }
  if (key === "security") return tlsModeOf(outbound);
  if (key === "transport_type") return transportKindOf(outbound);
  if (["server_name", "fingerprint", "public_key", "short_id", "spider_x", "pqv"].includes(key)) {
    const tls = asObject(outbound.tls);
    if (!tls) return "";
    const reality = asObject(tls.reality);
    return readString(key in tls ? tls[key] : reality?.[key]);
  }
  if (["path", "host", "mode", "x_padding_bytes"].includes(key)) {
    return readString(asObject(outbound.transport)?.[key]);
  }
  return readString(outbound[key]);
};

const tlsFieldOwner = (
  outbound: JsonObject,
  key: string,
): { target: JsonObject; key: string } | null => {
  if (!outbound.tls) return null;
  const tls = asObject(outbound.tls);
  if (!tls) return null;
  if (["public_key", "short_id", "spider_x", "pqv"].includes(key)) {
    if (tlsModeOf(outbound) !== "reality") return null;
    const reality = asObject(tls.reality) ?? {};
    tls.reality = reality;
    return { target: reality, key };
  }
  return { target: tls, key };
};

export const updateOutboundFieldValue = (
  outbound: JsonObject,
  field: ProfileFieldMeta,
  value: string,
): void => {
  if (field.key === "type") {
    setOutboundKind(outbound, value);
    return;
  }
  if (field.key === "security") {
    setTlsMode(outbound, value as TlsMode);
    return;
  }
  if (field.key === "transport_type") {
    setTransportKind(outbound, value as TransportSelection);
    return;
  }
  if (field.key === "server_port") {
    setOptionalNumber(outbound, "server_port", value);
    return;
  }
  if (["server_name", "fingerprint", "public_key", "short_id", "spider_x", "pqv"].includes(field.key)) {
    const owner = tlsFieldOwner(outbound, field.key);
    if (owner) setOptionalString(owner.target, owner.key, value);
    return;
  }
  if (["path", "host", "mode", "x_padding_bytes"].includes(field.key)) {
    const transport = asObject(outbound.transport);
    if (transport) setOptionalString(transport, field.key, value);
    return;
  }
  setOptionalString(outbound, field.key, value);
};

export const routingFields = (config: JsonObject): ProfileFieldMeta[] => [
  field(
    "route_final",
    "Default outbound",
    "Outbound used when no routing rule matches. It should normally point at this profile's own outbound tag.",
    "select",
    { options: outboundTagOptions(config) },
  ),
  field(
    "log_level",
    "Log level",
    "How much detail this profile writes to the log. Info is a good default; use Debug only while troubleshooting.",
    "select",
    { options: LOG_LEVEL_OPTIONS },
  ),
];

export const profileFormGroups = (config: JsonObject, outbound = primaryOutbound(config)): FieldGroup[] => {
  if (!outbound) return [];
  const kind = readString(outbound.type);
  const usesStreamOptions = streamProtocols.has(kind);
  const usesSecurity = securityProtocols.has(kind);
  return [
    {
      title: "Server and protocol",
      description: "Fields shown here change with the protocol type. These values are written to the profile only when you press Save.",
      fields: [...outboundBaseFields(), ...protocolFields(kind, outbound)],
    },
    ...(usesSecurity ? [{
      title: "TLS and REALITY",
      description: "Choose how the connection is encrypted. REALITY and TLS fields appear only when that security mode is active.",
      fields: tlsFields(outbound),
    }] : []),
    ...(usesStreamOptions ? [{
      title: "Transport",
      description: "Choose how the connection is framed. Extra transport fields appear only for the selected transport.",
      fields: transportFields(outbound),
    }] : []),
    {
      title: "Routing and logging",
      description: "Basic routing and log settings. Add or edit detailed rules, DNS, inbounds and other fields in Advanced JSON mode.",
      fields: routingFields(config),
    },
  ];
};
