import { makeIssue } from "../core/issues.js";
import { asObject, asString, asStrings, compactObject, joinPointer } from "../core/json.js";
import { issuesToResult, type Result } from "../core/result.js";
import type { Issue, JsonObject, JsonValue, SingboxInbound, SingboxOutbound } from "../core/types.js";
import { getRealityPublicKey } from "../generators/keys.js";
import { enabledReality, enabledTls, sectionItems } from "../singbox/access.js";
import { SHADOWSOCKS_2022_KEY_SIZES } from "../singbox/facts.js";
import type { ClientHost, ClientLogin } from "./types.js";

const QUIC_TYPES = new Set(["hysteria", "hysteria2", "tuic"]);
const TRANSPORT_TYPES = new Set(["vless", "vmess", "trojan"]);

/** Timeouts that keep a connection through mobile networks, as the panel sets them. */
export const CLIENT_TIMEOUTS = { idle_timeout: "15s", ping_timeout: "15s" } as const;

/** The users an inbound has in its config, with what their clients need. */
export function listInboundUsers(inbound: SingboxInbound | JsonObject): { readonly name: string; readonly login: ClientLogin }[] {
  const item = inbound as JsonObject;
  const users = sectionItems(item, "users");
  if (item.type === "shadowsocks" && users.length === 0) return [{ name: "", login: {} }];
  if (item.type === "snell" && users.length === 0) return [{ name: "", login: { password: asString(item.psk) } }];
  return users.map(([, user]) => {
    const text = (name: string): string | undefined => asString(user[name]) || undefined;
    return {
      name: asString(user.name) || asString(user.username),
      login: compactObject({ uuid: text("uuid"), username: text("username"), password: text("password") ?? text("auth_str") ?? text("userkey"), flow: text("flow") }) as ClientLogin
    };
  });
}

/**
 * The outbound a client needs for an inbound of a server. It is what the panel puts into sing-box subscriptions for the
 * protocols the panel manages.
 */
export function inboundToOutbound(inbound: SingboxInbound | JsonObject, login: ClientLogin, host: ClientHost): Result<SingboxOutbound> {
  const item = inbound as JsonObject;
  const type = asString(item.type);
  const issues: Issue[] = [];
  const problem = (severity: "error" | "warning", code: string, path: string, message: string, suggestion?: string): void =>
    void issues.push(makeIssue({ severity, code, category: "compatibility", path, message, ...(suggestion ? { suggestion } : {}) }));
  const need = (name: "uuid" | "username" | "password"): string | undefined => {
    if (!login[name]) problem("error", "SBK_EXPORT_LOGIN", "/users", `A ${type} client needs a ${name}.`);
    return login[name];
  };

  const port = host.port ?? item.listen_port;
  if (typeof port !== "number" || port < 1) problem("error", "SBK_EXPORT_PORT", "/listen_port", "The inbound has no fixed port, so clients cannot find it.", "Set listen_port, or give the host a port.");
  if (host.address.trim() === "") problem("error", "SBK_EXPORT_ADDRESS", "/listen", "Clients need the address of the server.");
  const base: Record<string, JsonValue | undefined> = { type, tag: host.tag ?? (asString(item.tag) || type), server: host.address, server_port: port };

  switch (type) {
    case "vless":
      Object.assign(base, { uuid: need("uuid"), flow: login.flow || undefined });
      break;
    case "vmess":
      Object.assign(base, { uuid: need("uuid") });
      break;
    case "trojan":
    case "anytls":
      Object.assign(base, { password: need("password") });
      break;
    case "shadowsocks":
      Object.assign(base, { method: item.method, password: shadowsocksPassword(item, login) ?? need("password") });
      break;
    case "hysteria2":
      Object.assign(base, { password: need("password"), obfs: clientObfs(item) });
      break;
    case "hysteria":
      // What the server sends is what the client receives.
      Object.assign(base, { up: item.down, up_mbps: item.down_mbps, down: item.up, down_mbps: item.up_mbps, obfs: asString(item.obfs) || undefined, auth_str: need("password") });
      break;
    case "tuic":
      Object.assign(base, { uuid: need("uuid"), password: need("password"), congestion_control: asString(item.congestion_control) || "cubic" });
      break;
    case "naive":
      Object.assign(base, { username: need("username"), password: need("password"), quic: asStrings(item.network).length > 0 && !asStrings(item.network).includes("tcp") ? true : undefined });
      break;
    case "snell":
      // A version 5 server takes version 4 clients, and sing-box has no version 5 client.
      Object.assign(base, { version: Number(item.version) === 5 ? 4 : item.version, psk: item.psk, userkey: sectionItems(item, "users").length > 0 ? need("password") : undefined, obfs_mode: item.obfs_mode, obfs_host: item.obfs_host });
      break;
    case "socks":
    case "mixed":
    case "http":
      Object.assign(base, { type: type === "http" ? "http" : "socks", ...(type === "http" ? {} : { version: "5" }), username: login.username, password: login.password });
      break;
    default:
      problem("error", "SBK_EXPORT_TYPE", "/type", `There is no client config for an inbound of the type ${type || "(none)"}.`);
      return issuesToResult({} as SingboxOutbound, issues);
  }

  const transport = TRANSPORT_TYPES.has(type) ? clientTransport(item, host, problem) : undefined;
  if (transport) base.transport = transport;
  const tls = clientTls(item, host, type, transport, problem);
  if (tls) base.tls = tls;
  return issuesToResult(compactObject(base) as unknown as SingboxOutbound, issues);
}

/** With users, a Shadowsocks 2022 client sends the key of the server and its own. */
function shadowsocksPassword(inbound: JsonObject, login: ClientLogin): string | undefined {
  const own = asString(inbound.password);
  if (!login.password) return sectionItems(inbound, "users").length === 0 && own !== "" ? own : undefined;
  return asString(inbound.method) in SHADOWSOCKS_2022_KEY_SIZES ? `${own}:${login.password}` : login.password;
}

function clientObfs(inbound: JsonObject): JsonObject | undefined {
  const obfs = asObject(inbound.obfs);
  return asString(obfs.type) === "" ? undefined : (obfs as JsonObject);
}

type Problem = (severity: "error" | "warning", code: string, path: string, message: string, suggestion?: string) => void;

function hostHeader(headers: JsonValue | undefined): string | undefined {
  const entry = Object.entries(asObject(headers)).find(([name]) => name.toLowerCase() === "host");
  return entry && asStrings(entry[1])[0];
}

function clientTransport(inbound: JsonObject, host: ClientHost, problem: Problem): JsonObject | undefined {
  const transport = asObject(inbound.transport);
  const type = asString(transport.type);
  const path = host.path || asString(transport.path) || undefined;
  const name = host.host || asStrings(transport.host)[0] || hostHeader(transport.headers);
  switch (type) {
    case "":
      return undefined;
    case "ws": {
      const early = Number(transport.max_early_data) > 0 && !host.path;
      return compactObject({ type, headers: name ? { host: [name] } : undefined, path, max_early_data: early ? transport.max_early_data : undefined, early_data_header_name: early ? transport.early_data_header_name : undefined });
    }
    case "httpupgrade":
      return compactObject({ type, host: name || undefined, path });
    case "grpc":
      return compactObject({ type, service_name: host.path || asString(transport.service_name) || undefined, ...CLIENT_TIMEOUTS });
    case "http":
      return compactObject({ type, ...CLIENT_TIMEOUTS, path, host: name ? [name] : undefined, method: asString(transport.method) || undefined });
    case "quic":
      return { type };
    default:
      problem("error", "SBK_EXPORT_TRANSPORT", joinPointer("", "transport", "type"), `The kit does not know the transport ${type}.`);
      return undefined;
  }
}

function clientTls(inbound: JsonObject, host: ClientHost, type: string, transport: JsonObject | undefined, problem: Problem): JsonObject | undefined {
  const tls = enabledTls(inbound);
  if (!tls) return undefined;
  const reality = enabledReality(inbound);
  const domains = asStrings(asObject(tls.acme).domain).concat(asStrings(asObject(tls.certificate_provider).domain));
  const serverName = host.serverName || asString(tls.server_name) || domains[0];
  if (!serverName) problem("warning", "SBK_EXPORT_SERVER_NAME", "/tls/server_name", "The client checks the certificate against the address, because the inbound has no server_name.", "Set server_name, or give the host one.");
  // naive uses the network code of Chrome, which always checks certificates.
  if (type === "naive") {
    if (host.allowInsecure) problem("warning", "SBK_EXPORT_NAIVE_INSECURE", "/tls", "naive clients always check the certificate, so a self-signed one does not work.", "Use a certificate of a public authority.");
    return compactObject({ enabled: true, server_name: serverName });
  }
  const isQuic = QUIC_TYPES.has(type) || transport?.type === "quic";
  const alpn = clientAlpn(asStrings(tls.alpn), host, type, transport);
  const fingerprint = host.fingerprint || (isQuic ? undefined : "chrome");
  const client: Record<string, JsonValue | undefined> = { enabled: true, server_name: serverName, insecure: host.allowInsecure ? true : undefined, utls: fingerprint ? { enabled: true, fingerprint } : undefined, alpn };
  if (reality) {
    const publicKey = getRealityPublicKey(asString(reality.private_key));
    if (!publicKey) problem("error", "SBK_REALITY_KEY", "/tls/reality/private_key", "The private key is not valid, so there is no public key for clients.", "Generate one with generateRealityKeyPair().");
    client.reality = compactObject({ enabled: true, public_key: publicKey, short_id: asStrings(reality.short_id).find((id) => id !== "") });
  }
  return compactObject(client);
}

/** Without a common protocol the server drops the connection, so what the client offers follows the inbound. */
function clientAlpn(own: readonly string[], host: ClientHost, type: string, transport: JsonObject | undefined): readonly string[] | undefined {
  if (transport?.type === "http") return ["h2"];
  if (host.alpn?.length) return host.alpn;
  if (transport || !QUIC_TYPES.has(type)) return undefined;
  if (own.length > 0) return own;
  // Hysteria2 speaks h3 unless told otherwise. A TUIC inbound without ALPN refuses clients that offer one, and Hysteria has a name of its own.
  return type === "hysteria2" ? ["h3"] : undefined;
}
