import { base64ToText, textToBase64 } from "../core/base64.js";
import { makeIssue } from "../core/issues.js";
import { asObject, asString, asStrings, compactObject, isJsonObject } from "../core/json.js";
import { issuesToResult, type Result } from "../core/result.js";
import type { Issue, JsonObject, JsonValue, SingboxOutbound } from "../core/types.js";
import { diffConfigs } from "../analyze/diff.js";
import { CLIENT_TIMEOUTS } from "./outbound.js";

type Parameters = Record<string, string | number | undefined>;

/** Percent-encoding as Python and Go do it, which also covers the signs that JavaScript leaves out. */
function encode(value: string, safe = ""): string {
  const text = encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
  return [...safe].reduce((result, char) => result.replaceAll(encodeURIComponent(char), char), text);
}

function query(parameters: Parameters): string {
  return Object.entries(parameters)
    .filter(([, value]) => value !== undefined && value !== "" && value !== 0)
    .map(([name, value]) => `${encode(name)}=${encode(String(value))}`)
    .join("&");
}

/** IPv6 addresses stand in brackets, so that the port can be told apart. */
function authority(outbound: JsonObject): string {
  const server = asString(outbound.server);
  return `${server.includes(":") && !server.startsWith("[") ? `[${server}]` : server}:${String(outbound.server_port ?? 443)}`;
}

function link(scheme: string, login: string, outbound: JsonObject, parameters: Parameters): string {
  const text = query(parameters);
  return `${scheme}://${login === "" ? "" : `${login}@`}${authority(outbound)}${text === "" ? "" : `?${text}`}#${encode(asString(outbound.tag), "/")}`;
}

function tlsParameters(outbound: JsonObject): Parameters {
  const tls = asObject(outbound.tls);
  if (tls.enabled !== true) return {};
  const reality = asObject(tls.reality);
  const utls = asObject(tls.utls);
  return {
    sni: asString(tls.server_name),
    fp: utls.enabled === true ? asString(utls.fingerprint) || "chrome" : undefined,
    alpn: asStrings(tls.alpn).join(","),
    ...(reality.enabled === true ? { pbk: asString(reality.public_key), sid: asString(reality.short_id) } : {}),
    allowInsecure: tls.insecure === true ? 1 : undefined
  };
}

function security(outbound: JsonObject): string {
  const tls = asObject(outbound.tls);
  if (tls.enabled !== true) return "none";
  return asObject(tls.reality).enabled === true ? "reality" : "tls";
}

type LinkTransport = { readonly network: string; readonly header: string; readonly path: string; readonly host: string };

/** The transport in the words of share links, which come from Xray. */
function linkTransport(outbound: JsonObject): LinkTransport {
  const transport = asObject(outbound.transport);
  const headers = Object.entries(asObject(transport.headers)).find(([name]) => name.toLowerCase() === "host");
  const host = asStrings(transport.host)[0] ?? (headers ? asStrings(headers[1])[0] : undefined) ?? "";
  const path = asString(transport.path);
  switch (transport.type) {
    case "ws":
      return { network: "ws", header: "none", path: Number(transport.max_early_data) > 0 ? `${path}?ed=${String(transport.max_early_data)}` : path, host };
    case "httpupgrade":
      return { network: "httpupgrade", header: "none", path, host };
    case "grpc":
      return { network: "grpc", header: "none", path: asString(transport.service_name), host: "" };
    case "http":
      // With TLS it is HTTP/2. Without, it is what Xray calls the http header of TCP.
      return security(outbound) === "none" ? { network: "tcp", header: "http", path, host } : { network: "h2", header: "none", path, host };
    case "quic":
      return { network: "quic", header: "none", path: "", host: "" };
    default:
      return { network: "tcp", header: "none", path: "", host: "" };
  }
}

function v2rayParameters(outbound: JsonObject): Parameters {
  const { network, header, path, host } = linkTransport(outbound);
  const place = network === "grpc" ? { serviceName: path, mode: "gun" } : { path, host };
  return { security: security(outbound), type: network, headerType: header, flow: asString(outbound.flow), ...place, ...tlsParameters(outbound) };
}

const BUILDERS: Readonly<Record<string, (outbound: JsonObject) => string>> = {
  vless: (outbound) => link("vless", encode(asString(outbound.uuid)), outbound, { encryption: "none", ...v2rayParameters(outbound) }),
  trojan: (outbound) => link("trojan", encode(asString(outbound.password), ":"), outbound, v2rayParameters(outbound)),
  vmess: (outbound) => {
    const { network, header, path, host } = linkTransport(outbound);
    const payload = {
      v: "2",
      ps: asString(outbound.tag),
      add: asString(outbound.server),
      port: outbound.server_port,
      id: asString(outbound.uuid),
      aid: String(outbound.alter_id ?? 0),
      scy: asString(outbound.security) || "auto",
      net: network,
      type: network === "grpc" ? "gun" : header,
      path,
      host,
      tls: security(outbound) === "none" ? "" : security(outbound),
      ...tlsParameters(outbound)
    };
    return `vmess://${textToBase64(JSON.stringify(Object.fromEntries(Object.entries(payload).filter(([, value]) => value !== undefined && value !== ""))))}`;
  },
  shadowsocks: (outbound) => {
    const plugin = asString(outbound.plugin);
    const options = asString(outbound.plugin_opts);
    return link("ss", textToBase64(`${asString(outbound.method)}:${asString(outbound.password)}`), outbound, { plugin: plugin === "" || options === "" ? plugin : `${plugin};${options}` });
  },
  hysteria2: (outbound) => {
    const obfs = asObject(outbound.obfs);
    const password = asString(obfs.password);
    const isSalamander = obfs.type === "salamander";
    // `fm` says the same to Xray clients.
    const mask = isSalamander ? JSON.stringify({ udp: [{ type: "salamander", settings: { password } }] }) : undefined;
    const ports = asStrings(outbound.server_ports).map((range) => range.replace(":", "-")).join(",");
    return link("hysteria2", encode(asString(outbound.password), ":"), outbound, { obfs: asString(obfs.type), "obfs-password": password, mport: ports, fm: mask, ...tlsParameters(outbound) });
  },
  hysteria: (outbound) => {
    const { sni, alpn, allowInsecure } = tlsParameters(outbound);
    const obfs = asString(outbound.obfs);
    return link("hysteria", "", outbound, { protocol: "udp", auth: asString(outbound.auth_str), peer: sni, insecure: allowInsecure, upmbps: Number(outbound.up_mbps ?? 0), downmbps: Number(outbound.down_mbps ?? 0), alpn, obfs: obfs === "" ? undefined : "xplus", obfsParam: obfs });
  },
  tuic: (outbound) => {
    const tls = tlsParameters(outbound);
    const login = `${encode(asString(outbound.uuid))}:${encode(asString(outbound.password))}`;
    // Clients read one of two names for the same thing.
    return link("tuic", login, outbound, { congestion_control: asString(outbound.congestion_control) || "cubic", udp_relay_mode: asString(outbound.udp_relay_mode) || "native", ...tls, allow_insecure: tls.allowInsecure });
  },
  anytls: (outbound) => {
    const tls = tlsParameters(outbound);
    return link("anytls", encode(asString(outbound.password)), outbound, { security: security(outbound), ...tls, insecure: tls.allowInsecure });
  },
  naive: (outbound) => link(outbound.quic === true ? "naive+quic" : "naive+https", `${encode(asString(outbound.username))}:${encode(asString(outbound.password))}`, outbound, { sni: asString(asObject(outbound.tls).server_name) }),
  socks: (outbound) => link("socks5", userInfo(outbound), outbound, {}),
  http: (outbound) => link(asObject(outbound.tls).enabled === true ? "https" : "http", userInfo(outbound), outbound, { sni: asString(asObject(outbound.tls).server_name) })
};

function userInfo(outbound: JsonObject): string {
  const username = asString(outbound.username);
  const password = asString(outbound.password);
  return username === "" && password === "" ? "" : `${encode(username)}:${encode(password)}`;
}

/** Outbound types that have a share link. */
export const linkTypes: readonly string[] = Object.keys(BUILDERS);

/** The share link of an outbound. A warning names every setting the link cannot carry. */
export function outboundToUri(input: SingboxOutbound | JsonObject): Result<string> {
  const outbound = input as JsonObject;
  const type = asString(outbound.type);
  const build = Object.hasOwn(BUILDERS, type) ? BUILDERS[type] : undefined;
  if (!build) return issuesToResult("", [makeIssue({ code: "SBK_EXPORT_TYPE", severity: "error", category: "compatibility", path: "/type", message: `There are no share links for ${type || "an outbound without a type"}.` })]);
  if (asString(outbound.server) === "") return issuesToResult("", [makeIssue({ code: "SBK_EXPORT_ADDRESS", severity: "error", category: "compatibility", path: "/server", message: "The link needs the address of a server." })]);
  const uri = build(outbound);
  const back = uriToOutbound(uri);
  if (!back.ok) return back;
  const lost = diffConfigs(comparable(outbound), comparable(back.value as unknown as JsonObject)).filter((entry) => entry.op !== "added");
  return issuesToResult(uri, lost.map((entry) => makeIssue({ code: "SBK_EXPORT_LOST", severity: "warning", category: "compatibility", path: entry.path, message: "The share link cannot carry this setting.", suggestion: "Use a sing-box config for these clients." })));
}

/** Settings that say the same as nothing. */
const SILENT: Readonly<Record<string, readonly JsonValue[]>> = { security: ["auto"], version: ["5"], idle_timeout: [CLIENT_TIMEOUTS.idle_timeout], ping_timeout: [CLIENT_TIMEOUTS.ping_timeout], udp_relay_mode: ["native"], congestion_control: ["cubic"] };

function comparable(value: JsonObject): JsonObject {
  return Object.fromEntries(
    Object.entries(value).flatMap(([name, item]) => {
      if (item === undefined || item === null || item === "" || item === 0 || item === false || (Array.isArray(item) && item.length === 0) || SILENT[name]?.includes(item)) return [];
      if (isJsonObject(item)) {
        const inner = comparable(item);
        return Object.keys(inner).length === 0 ? [] : [[name, inner]];
      }
      // One value and a list of one are the same.
      return [[name, Array.isArray(item) && item.length === 1 ? (item[0] as JsonValue) : item]];
    })
  );
}

// Reading links

class LinkProblem extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
  }
}

function decode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    throw new LinkProblem("SBK_LINK_SYNTAX", "The link has a broken percent sign.");
  }
}

type Parts = { readonly scheme: string; readonly login: string; readonly server: string; readonly port: number; readonly tag: string; readonly parameters: ReadonlyMap<string, string> };

function readQuery(text: string): Map<string, string> {
  const parameters = new Map<string, string>();
  for (const pair of text.split("&")) {
    const equals = pair.indexOf("=");
    if (equals > 0) parameters.set(decode(pair.slice(0, equals)), decode(pair.slice(equals + 1).replace(/\+/g, "%20")));
  }
  return parameters;
}

/** Takes a link apart by hand, because base64 in the login may hold a slash, where URL parsers end the address. */
function split(uri: string, fallbackPort?: number): Parts {
  const [, scheme = "", rest = ""] = /^([a-zA-Z][\w+.-]*):\/\/(.*)$/s.exec(uri) ?? [];
  const [body = "", ...fragment] = rest.split("#");
  const [head = "", ...search] = body.split("?");
  const at = head.lastIndexOf("@");
  const place = head.slice(at + 1).replace(/\/.*$/, "");
  // The last form is an IPv6 address without the brackets it needs, which some programs write.
  const match = /^(?:(\[[^\]]+\]|[^:]+)(?::(\d+))?|([0-9a-fA-F:]+):(\d+))$/.exec(place);
  const address = match?.[1] ?? match?.[3];
  const port = Number(match?.[2] ?? match?.[4] ?? fallbackPort);
  if (!address || !(port >= 1 && port <= 65535)) throw new LinkProblem("SBK_LINK_ADDRESS", "The link has no valid address and port.");
  const parameters = readQuery(search.join("?"));
  const server = address.replace(/^\[|\]$/g, "");
  return { scheme: scheme.toLowerCase(), login: at < 0 ? "" : head.slice(0, at), server, port, tag: decode(fragment.join("#")) || server, parameters };
}

function isTrue(value: string | undefined): boolean {
  return value !== undefined && /^(1|true)$/i.test(value);
}

function readTls(get: (name: string) => string | undefined, mode: string, hasBrowser: boolean): JsonObject | undefined {
  if (mode === "none" || mode === "") return undefined;
  if (mode !== "tls" && mode !== "reality") throw new LinkProblem("SBK_LINK_SECURITY", `sing-box has no security "${mode}".`);
  const fingerprint = get("fp") ?? "";
  const alpn = (get("alpn") ?? "").split(",").filter(Boolean);
  const isReality = mode === "reality";
  return compactObject({
    enabled: true,
    server_name: get("sni") || get("peer") || undefined,
    insecure: ["allowInsecure", "allow_insecure", "insecure"].some((name) => isTrue(get(name))) || undefined,
    utls: hasBrowser && (fingerprint !== "" || isReality) ? { enabled: true, fingerprint: fingerprint || "chrome" } : undefined,
    alpn: alpn.length > 0 ? alpn : undefined,
    reality: isReality ? compactObject({ enabled: true, public_key: get("pbk") ?? "", short_id: get("sid") || undefined }) : undefined
  });
}

function readTransport(network: string, header: string, path: string, host: string): JsonObject | undefined {
  const name = host.split(",")[0] || undefined;
  switch (network) {
    case "":
    case "tcp":
    case "raw":
      return header === "http" ? compactObject({ type: "http", ...CLIENT_TIMEOUTS, path: path || undefined, host: name ? [name] : undefined }) : undefined;
    case "h2":
    case "http":
      return compactObject({ type: "http", ...CLIENT_TIMEOUTS, path: path || undefined, host: name ? [name] : undefined });
    case "ws": {
      const early = /^(.*?)\?ed=(\d+)/.exec(path);
      return compactObject({ type: "ws", headers: name ? { host: [name] } : undefined, path: (early ? early[1] : path) || undefined, max_early_data: early ? Number(early[2]) : undefined, early_data_header_name: early ? "Sec-WebSocket-Protocol" : undefined });
    }
    case "httpupgrade":
      return compactObject({ type: "httpupgrade", host: name, path: path.replace(/\?ed=\d+.*$/, "") || undefined });
    case "grpc":
    case "gun":
      return compactObject({ type: "grpc", service_name: path || undefined, ...CLIENT_TIMEOUTS });
    case "quic":
      if (header !== "" && header !== "none") throw new LinkProblem("SBK_LINK_TRANSPORT", "sing-box has no QUIC transport with a header.");
      return { type: "quic" };
    default:
      throw new LinkProblem("SBK_LINK_TRANSPORT", `sing-box has no transport "${network}".`);
  }
}

function v2ray(parts: Parts, type: string, login: JsonObject, defaultSecurity: string): JsonObject {
  const get = (name: string): string | undefined => parts.parameters.get(name);
  const network = get("type") ?? "tcp";
  const encryption = get("encryption") ?? "none";
  if (type === "vless" && encryption !== "none" && encryption !== "") throw new LinkProblem("SBK_LINK_ENCRYPTION", "sing-box does not support VLESS encryption.");
  const transport = readTransport(network, get("headerType") ?? "", (network === "grpc" || network === "gun" ? get("serviceName") : get("path")) ?? "", get("host") ?? "");
  const tls = readTls(get, get("security") ?? defaultSecurity, true);
  return finish(parts, type, { ...login, ...(get("flow") ? { flow: get("flow") as string } : {}) }, transport, transport?.type === "http" && tls ? { ...tls, alpn: ["h2"] } : tls);
}

function finish(parts: Pick<Parts, "server" | "port" | "tag">, type: string, login: JsonObject, transport?: JsonObject, tls?: JsonObject): JsonObject {
  return compactObject({ type, tag: parts.tag, server: parts.server, server_port: parts.port, ...login, transport, tls });
}

/** `name:password`, where the name has no colon. */
function pair(login: string): readonly [string, string] {
  const colon = login.indexOf(":");
  return colon < 0 ? [decode(login), ""] : [decode(login.slice(0, colon)), decode(login.slice(colon + 1))];
}

function readVmess(uri: string): JsonObject {
  const text = base64ToText(uri.slice("vmess://".length).split("#")[0] ?? "");
  let data: unknown;
  try {
    data = JSON.parse(text ?? "");
  } catch {
    throw new LinkProblem("SBK_LINK_SYNTAX", "The VMess link is not base64 with JSON inside.");
  }
  const values = asObject(data);
  const get = (name: string): string | undefined => (values[name] === undefined || values[name] === null ? undefined : String(values[name]));
  const port = Number(get("port"));
  const server = (get("add") ?? "").replace(/^\[|\]$/g, "");
  if (server === "" || !(port >= 1 && port <= 65535)) throw new LinkProblem("SBK_LINK_ADDRESS", "The link has no valid address and port.");
  const network = get("net") ?? "tcp";
  const transport = readTransport(network, network === "grpc" || network === "gun" ? "" : get("type") ?? "", get("path") ?? "", get("host") ?? "");
  const tls = readTls(get, get("tls") ?? "", true);
  const method = get("scy") ?? "";
  const alterId = Number(get("aid") ?? 0);
  const login = { uuid: get("id") ?? "", ...(method !== "" && method !== "auto" ? { security: method } : {}), ...(alterId > 0 ? { alter_id: alterId } : {}) };
  return finish({ server, port, tag: get("ps") || server }, "vmess", login, transport, transport?.type === "http" && tls ? { ...tls, alpn: ["h2"] } : tls);
}

function readShadowsocks(uri: string): JsonObject {
  const [body = "", fragment = ""] = uri.slice("ss://".length).split("#");
  // The old form is base64 as a whole.
  const whole = body.includes("@") ? undefined : base64ToText(decode(body.split("?")[0] ?? ""));
  const parts = split(whole === undefined ? uri : `ss://${whole}#${fragment}`);
  const plain = whole !== undefined || parts.login.includes(":") ? parts.login : base64ToText(decode(parts.login));
  const colon = plain?.indexOf(":") ?? -1;
  if (plain === undefined || colon < 1) throw new LinkProblem("SBK_LINK_LOGIN", "The Shadowsocks link has no method and password.");
  const read = (text: string): string => (whole === undefined && parts.login.includes(":") ? decode(text) : text);
  // Xray has two short names for methods.
  const method = read(plain.slice(0, colon)).replace(/^(x?chacha20)-poly1305$/, "$1-ietf-poly1305");
  const [plugin = "", ...options] = (parts.parameters.get("plugin") ?? "").split(";");
  return finish(parts, "shadowsocks", { method, password: read(plain.slice(colon + 1)), ...(plugin === "" ? {} : { plugin: plugin === "simple-obfs" ? "obfs-local" : plugin }), ...(options.length === 0 ? {} : { plugin_opts: options.join(";") }) });
}

/** Port ranges: links write 1000-2000, sing-box 1000:2000. */
function portRanges(text: string): string[] {
  return text.split(",").filter(Boolean).map((range) => (range.includes("-") ? range.replace("-", ":") : `${range}:${range}`));
}

function readHysteria2(uri: string): JsonObject {
  // The port may be a list with ranges, which replaces the one port.
  const ranges = /^[^?#]*?(?:@|:\/\/)(?:\[[^\]]+\]|[^:@/?#]+):(\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*)(?=[/?#]|$)/.exec(uri)?.[1] ?? "";
  const hops = /[,-]/.test(ranges);
  const parts = split(hops ? uri.replace(`:${ranges}`, `:${/^\d+/.exec(ranges)?.[0] ?? ""}`) : uri, 443);
  const get = (name: string): string | undefined => parts.parameters.get(name);
  const ports = portRanges(get("mport") ?? get("mports") ?? (hops ? ranges : ""));
  const obfs = get("obfs") ?? "";
  if (obfs !== "" && obfs !== "none" && obfs !== "salamander") throw new LinkProblem("SBK_LINK_OBFS", `sing-box has no obfuscation "${obfs}" in links.`);
  return finish(
    parts,
    "hysteria2",
    { password: decode(parts.login), ...(ports.length > 0 ? { server_ports: ports } : {}), ...(obfs === "salamander" ? { obfs: { type: obfs, password: get("obfs-password") ?? "" } } : {}) },
    undefined,
    readTls(get, "tls", false)
  );
}

const READERS: Readonly<Record<string, (uri: string) => JsonObject>> = {
  vmess: readVmess,
  vless: (uri) => {
    const parts = split(uri);
    return v2ray(parts, "vless", { uuid: decode(parts.login) }, "none");
  },
  trojan: (uri) => {
    const parts = split(uri);
    return v2ray(parts, "trojan", { password: decode(parts.login) }, "tls");
  },
  ss: readShadowsocks,
  hysteria2: readHysteria2,
  hy2: readHysteria2,
  hysteria: (uri) => {
    const parts = split(uri);
    const get = (name: string): string | undefined => parts.parameters.get(name);
    const number = (name: string): number => Number.parseInt(get(name) ?? "", 10) || 0;
    if (![undefined, "", "udp"].includes(get("protocol"))) throw new LinkProblem("SBK_LINK_TRANSPORT", `sing-box has no Hysteria over ${get("protocol")}.`);
    return finish(parts, "hysteria", compactObject({ up_mbps: number("upmbps"), down_mbps: number("downmbps"), auth_str: get("auth") || undefined, obfs: get("obfsParam") || undefined }), undefined, readTls(get, "tls", false));
  },
  tuic: (uri) => {
    const parts = split(uri);
    const [uuid, password] = pair(parts.login);
    const mode = parts.parameters.get("udp_relay_mode") ?? "native";
    return finish(parts, "tuic", { uuid, password, congestion_control: parts.parameters.get("congestion_control") || "cubic", ...(mode === "native" || mode === "" ? {} : { udp_relay_mode: mode }) }, undefined, readTls((name) => parts.parameters.get(name), "tls", false));
  },
  anytls: (uri) => {
    const parts = split(uri, 443);
    const mode = parts.parameters.get("security") || (parts.parameters.has("pbk") ? "reality" : "tls");
    return finish(parts, "anytls", { password: decode(parts.login) }, undefined, readTls((name) => parts.parameters.get(name), mode, true));
  },
  "naive+https": (uri) => readNaive(uri, false),
  "naive+quic": (uri) => readNaive(uri, true),
  socks: (uri) => readProxy(uri, "socks"),
  socks5: (uri) => readProxy(uri, "socks"),
  socks5h: (uri) => readProxy(uri, "socks"),
  http: (uri) => readProxy(uri, "http"),
  https: (uri) => readProxy(uri, "http")
};

function readNaive(uri: string, quic: boolean): JsonObject {
  const parts = split(uri, 443);
  const [username, password] = pair(parts.login);
  return finish(parts, "naive", { username, password, ...(quic ? { quic } : {}) }, undefined, { enabled: true, server_name: parts.parameters.get("sni") || parts.server });
}

function readProxy(uri: string, type: "socks" | "http"): JsonObject {
  const parts = split(uri, type === "socks" ? 1080 : uri.startsWith("https") ? 443 : 80);
  // Some clients write the login as base64.
  const text = parts.login !== "" && !parts.login.includes(":") ? base64ToText(decode(parts.login)) : undefined;
  const [username, password] = text?.includes(":") ? [text.slice(0, text.indexOf(":")), text.slice(text.indexOf(":") + 1)] : pair(parts.login);
  const login = { ...(username === "" ? {} : { username }), ...(password === "" ? {} : { password }) };
  return finish(parts, type, type === "socks" ? { version: "5", ...login } : login, undefined, parts.scheme === "https" ? { enabled: true, server_name: parts.parameters.get("sni") || parts.server } : undefined);
}

/** What newer links say that sing-box has no setting for. */
const UNREAD: Readonly<Record<string, string>> = {
  pcs: "the pinned certificate, because sing-box pins the public key instead",
  pinSHA256: "the pinned certificate, because sing-box pins the public key instead",
  ech: "the ECH settings",
  pqv: "the ML-DSA-65 check of REALITY",
  vcn: "the names to check in the certificate",
  heartbeatPeriod: "the WebSocket heartbeat"
};

/** Reads a share link: vless, vmess, trojan, ss, hysteria2 (hy2), hysteria, tuic, anytls, naive+https, naive+quic, socks5 and http. */
export function uriToOutbound(input: string): Result<SingboxOutbound> {
  const uri = input.trim();
  const scheme = /^([a-zA-Z][\w+.-]*):\/\//.exec(uri)?.[1]?.toLowerCase();
  const fail = (code: string, message: string): Result<SingboxOutbound> => issuesToResult({} as SingboxOutbound, [makeIssue({ code, severity: "error", category: "import", path: "/", message })]);
  if (scheme === undefined) return fail("SBK_LINK_SYNTAX", "This is not a share link.");
  const read = Object.hasOwn(READERS, scheme) ? READERS[scheme] : undefined;
  if (!read) return fail("SBK_LINK_SCHEME", `The kit cannot read ${scheme} links.`);
  try {
    const outbound = read(uri);
    const issues: Issue[] = [];
    const parameters = readQuery((uri.split("#")[0] ?? "").split("?").slice(1).join("?"));
    for (const text of new Set(Object.entries(UNREAD).flatMap(([name, value]) => (parameters.get(name) ? [value] : [])))) {
      issues.push(makeIssue({ code: "SBK_LINK_UNREAD", severity: "warning", category: "import", path: "/tls", message: `The outbound does not have ${text}.` }));
    }
    return issuesToResult(outbound as unknown as SingboxOutbound, issues);
  } catch (problem) {
    if (problem instanceof LinkProblem) return fail(problem.code, problem.message);
    throw problem;
  }
}
