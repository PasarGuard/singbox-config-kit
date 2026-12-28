import type { SingboxConfig } from "../core/generated-types.js";
import { asList, asObject, asString, asStrings, isJsonObject, joinPointer } from "../core/json.js";
import type { ExplainEntry, JsonObject, JsonValue } from "../core/types.js";
import { enabledReality, enabledTls, listenTransports, sectionItems } from "../singbox/access.js";
import { DEFAULT_LISTEN } from "../singbox/facts.js";

const NAMES: Readonly<Record<string, string>> = {
  vless: "VLESS", vmess: "VMess", trojan: "Trojan", shadowsocks: "Shadowsocks", hysteria: "Hysteria", hysteria2: "Hysteria2", tuic: "TUIC", anytls: "AnyTLS", naive: "Naive",
  shadowtls: "ShadowTLS", snell: "Snell", socks: "SOCKS", http: "HTTP proxy", mixed: "SOCKS and HTTP proxy", tun: "TUN", tproxy: "TProxy", redirect: "Redirect", direct: "Direct", cloudflared: "Cloudflare Tunnel",
  block: "Block", selector: "Selector", urltest: "Fastest of a group", ssh: "SSH", tor: "Tor", bridge: "Bridge", wireguard: "WireGuard", tailscale: "Tailscale", openconnect: "OpenConnect",
  "openvpn-client": "OpenVPN client", "openvpn-server": "OpenVPN server"
};

/** The name of a protocol as people write it. */
export function getTypeName(type: string): string {
  return Object.hasOwn(NAMES, type) ? (NAMES[type] as string) : type;
}

function security(item: JsonObject): string | undefined {
  const tls = enabledTls(item);
  if (!tls) return undefined;
  const reality = enabledReality(item);
  const name = asString(tls.server_name);
  return `${reality ? "REALITY" : "TLS"}${name === "" ? "" : ` as ${name}`}`;
}

function transport(item: JsonObject): string | undefined {
  const options = asObject(item.transport);
  const type = asString(options.type);
  if (type === "") return undefined;
  const place = asString(options.path) || asString(options.service_name);
  return `over ${type}${place === "" ? "" : ` at ${place}`}`;
}

function sentence(parts: readonly (string | undefined)[]): string {
  return `${parts.filter((part) => part !== undefined && part !== "").join(", ")}.`;
}

function explainInbound(item: JsonObject): string {
  const networks = listenTransports(item);
  const place = networks.length === 0 ? undefined : `listens on ${asString(item.listen) || DEFAULT_LISTEN} port ${typeof item.listen_port === "number" && item.listen_port > 0 ? item.listen_port : "chosen by the system"} (${networks.map((network) => network.toUpperCase()).join(" and ")})`;
  const users = asList(item.users).length;
  return sentence([place ?? "opens no port", security(item), transport(item), users > 0 ? `${users} ${users === 1 ? "user" : "users"} in the config` : undefined]);
}

function explainOutbound(item: JsonObject): string {
  const members = asStrings(item.outbounds);
  if (item.type === "selector") return sentence([`uses ${asString(item.default) || members[0] || "nothing"} until another one of ${members.join(", ")} is chosen`]);
  if (item.type === "urltest") return sentence([`uses the fastest one of ${members.join(", ")}`]);
  if (item.type === "direct") return sentence(["connects to the destination by itself", item.detour ? `through ${asString(item.detour)}` : undefined]);
  if (item.type === "block") return "Refuses every connection.";
  const server = asString(item.server);
  const port = item.server_port;
  return sentence([server === "" ? "connects" : `connects to ${server}${port === undefined ? "" : ` port ${String(port)}`}`, security(item), transport(item), item.detour ? `through ${asString(item.detour)}` : undefined]);
}

const ACTION_FIELDS = new Set(["type", "mode", "rules", "invert", "action", "outbound", "server", "strategy", "method", "no_drop", "sniffer", "timeout", "override_address", "override_port", "network_strategy", "fallback_delay", "udp_disable_domain_unmapping", "udp_connect", "udp_timeout", "tls_fragment", "tls_fragment_fallback_delay", "tls_record_fragment", "tls_spoof", "tls_spoof_method", "disable_cache", "disable_optimistic_cache", "rewrite_ttl", "client_subnet", "remove_client_subnet", "speculative", "race", "rcode", "answer", "ns", "extra", "match_response"]);

function conditionText(name: string, value: JsonValue | undefined): string {
  const label = name.replace(/_/g, " ");
  if (value === true) return label;
  const values = isJsonObject(value) ? Object.keys(value) : asList(value).map(String);
  const shown = values.slice(0, 3).join(" or ");
  return `${label} is ${shown}${values.length > 3 ? ` or ${values.length - 3} more` : ""}`;
}

/** What a rule looks at, in words. */
export function describeConditions(rule: JsonObject): string {
  const not = rule.invert === true ? "not " : "";
  if (rule.type === "logical") {
    const parts = sectionItems(rule, "rules").map(([, item]) => `(${describeConditions(item)})`);
    return `${not}${parts.join(rule.mode === "or" ? " or " : " and ")}`;
  }
  const conditions = Object.entries(rule).filter(([name, value]) => !ACTION_FIELDS.has(name) && value !== undefined && value !== null && value !== false && value !== "" && !(Array.isArray(value) && value.length === 0));
  if (conditions.length === 0) return "everything";
  const text = conditions.map(([name, value]) => conditionText(name, value)).join(", ");
  return not === "" ? text : `not (${text})`;
}

function explainAction(rule: JsonObject, target: string): string {
  const action = asString(rule.action) || "route";
  const name = asString(rule[target]);
  switch (action) {
    case "route":
      return `goes to ${name || "nothing"}`;
    case "reject":
      return rule.method === "drop" ? "is dropped without an answer" : "is refused";
    case "hijack-dns":
      return "is answered by the DNS section";
    case "sniff":
      return "is looked into, to find its protocol and domain";
    case "resolve":
      return "gets its domain resolved";
    case "bypass":
      return "goes around sing-box where the system can do that";
    case "evaluate":
      return `is asked at ${name || "nothing"}, and the next rules can look at the answer`;
    case "respond":
      return "gets the answer that was asked for before";
    case "predefined":
      return `gets a fixed answer${asString(rule.rcode) === "" ? "" : ` (${asString(rule.rcode)})`}`;
    default:
      return "gets other options";
  }
}

/** The config in words, entry by entry and in the order in which sing-box uses it. */
export function explainConfig(input: SingboxConfig | JsonObject): ExplainEntry[] {
  const config = input as JsonObject;
  const entries: ExplainEntry[] = [];
  const add = (path: string, title: string, detail: string): void => void entries.push({ path, title, detail: detail.charAt(0).toUpperCase() + detail.slice(1) });
  const title = (item: JsonObject, kind: string): string => `${getTypeName(asString(item.type))} ${kind}${asString(item.tag) === "" ? "" : ` "${asString(item.tag)}"`}`;
  for (const [index, item] of sectionItems(config, "inbounds")) add(joinPointer("/inbounds", index), title(item, "inbound"), explainInbound(item));
  for (const [index, item] of sectionItems(config, "endpoints")) add(joinPointer("/endpoints", index), title(item, "endpoint"), sentence([asStrings(item.address).length > 0 ? `has the address ${asStrings(item.address).join(" and ")}` : "works as inbound and outbound", asList(item.peers).length > 0 ? `${asList(item.peers).length} peers in the config` : undefined]));
  const route = asObject(config.route);
  for (const [index, rule] of sectionItems(route, "rules")) add(joinPointer("/route/rules", index), `Route rule ${index + 1}`, `Traffic with ${describeConditions(rule)} ${explainAction(rule, "outbound")}.`.replace("Traffic with everything", "All traffic"));
  const outbounds = sectionItems(config, "outbounds");
  const final = asString(route.final) || asString(outbounds[0]?.[1].tag);
  add("/route/final", "Everything else", final === "" ? "connects to the destination by itself." : `goes to ${final}.`);
  for (const [index, item] of outbounds) add(joinPointer("/outbounds", index), title(item, "outbound"), explainOutbound(item));
  const dns = asObject(config.dns);
  const servers = sectionItems(dns, "servers");
  for (const [index, server] of servers) add(joinPointer("/dns/servers", index), `DNS server "${asString(server.tag)}"`, sentence([`type ${asString(server.type) || "unknown"}`, asString(server.server) || undefined, server.detour ? `through ${asString(server.detour)}` : undefined]));
  for (const [index, rule] of sectionItems(dns, "rules")) add(joinPointer("/dns/rules", index), `DNS rule ${index + 1}`, `A question with ${describeConditions(rule)} ${explainAction(rule, "server")}.`.replace("A question with everything", "Every question"));
  if (servers.length > 0) add("/dns/final", "Every other question", `goes to ${asString(dns.final) || asString(servers[0]?.[1].tag) || "the first DNS server"}.`);
  return entries;
}
