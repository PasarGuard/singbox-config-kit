import type { JsonValue } from "../core/types.js";
import { DEFAULT_LISTEN, SHADOWSOCKS_2022_KEY_SIZES, SHADOWSOCKS_AEAD_METHODS, SHADOWSOCKS_SINGLE_USER_2022, TLS_CIPHER_SUITES, TLS_REQUIRED_TYPES, VISION_FLOW } from "../singbox/facts.js";
import { singboxManifest } from "../singbox/manifest.js";
import { getSingboxJsonSchema } from "../singbox/release.js";
import type { SchemaNode, SingboxFieldFacts } from "../singbox/schema-types.js";
import type { FormCondition, FormControl, FormField, FormGenerator } from "./types.js";

type Mutable<T> = { -readonly [K in keyof T]: T[K] };
type Shape = Omit<Mutable<FormField>, "name" | "label">;

const REF = "#/$defs/";

const WORDS: Readonly<Record<string, string>> = {
  tls: "TLS", utls: "uTLS", ech: "ECH", sni: "SNI", alpn: "ALPN", uuid: "UUID", dns: "DNS", ip: "IP", tcp: "TCP", udp: "UDP", mtu: "MTU", psk: "PSK", acme: "ACME", http: "HTTP", url: "URL", id: "ID", ssh: "SSH", quic: "QUIC",
  bbr: "BBR", rtt: "RTT", ttl: "TTL", cidr: "CIDR", geoip: "GeoIP", mac: "MAC", ssid: "SSID", bssid: "BSSID", rcode: "response code", obfs: "obfuscation", netns: "network namespace", nat: "NAT", iproute2: "iproute2", nfqueue: "NFQUEUE", mptcp: "MPTCP",
  addr: "address", min: "minimum", max: "maximum", tx: "TX", rx: "RX", wifi: "Wi-Fi", reality: "REALITY", mbps: "(Mbps)", inet4: "IPv4", inet6: "IPv6", sha256: "SHA-256", ns: "NS", ntp: "NTP", uid: "UID", pid: "PID", stun: "STUN", derp: "DERP", hip: "HIP", userkey: "user key"
};

/** `server_name` becomes "Server name". */
export function toLabel(name: string): string {
  const words = name.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase().split(/[_-]/).map((word) => WORDS[word] ?? word);
  const text = words.join(" ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const SECRET = /(^|_)(password|psk|preshared_key|pre_shared_key|private_key|auth_str|auth_key|auth_token|token|secret|mac_key|api_key|userkey|client_key|key_passphrase|passphrase)$/;
const LONG_TEXT = new Set(["certificate", "client_certificate", "key", "client_key", "config"]);

const SUGGESTIONS: Readonly<Record<string, readonly JsonValue[]>> = {
  flow: [VISION_FLOW],
  cipher_suites: TLS_CIPHER_SUITES,
  packet_encoding: ["xudp", "packetaddr"]
};

const GENERATORS: Readonly<Record<string, FormGenerator>> = {
  uuid: "uuid",
  password: "password",
  auth_str: "password",
  psk: "password",
  userkey: "password",
  "InboundRealityOptions.private_key": "reality-private-key",
  "InboundRealityOptions.short_id": "reality-short-id",
  "wireguard.private_key": "wireguard-private-key",
  "WireGuardPeer.pre_shared_key": "wireguard-preshared-key",
  "shadowsocks.password": "shadowsocks-password",
  "ShadowsocksUser.password": "shadowsocks-password"
};

const isOn = (...path: string[]): FormCondition => ({ path, is: [true] });
const isSet = (...path: string[]): FormCondition => ({ path, not: [""] });
const entry = (path: readonly string[], test: Pick<FormCondition, "is" | "not">): FormCondition => ({ path, from: "entry", ...test });

const MULTI_USER_METHODS = [...SHADOWSOCKS_AEAD_METHODS, ...Object.keys(SHADOWSOCKS_2022_KEY_SIZES).filter((method) => method !== SHADOWSOCKS_SINGLE_USER_2022)];
const RELAY_METHODS = Object.keys(SHADOWSOCKS_2022_KEY_SIZES).filter((method) => method !== SHADOWSOCKS_SINGLE_USER_2022);
const WITHOUT_REALITY: FormCondition = { path: ["reality", "enabled"], not: [true] };
const NOT_QUIC = entry(["type"], { not: [...TLS_REQUIRED_TYPES] });
const VISION_NEEDS = [entry(["tls", "enabled"], { is: [true] }), entry(["transport", "type"], { is: [""] })];

/** When a field matters, by the definition or the type it is in. Rules that hold everywhere are in `commonConditions`. */
const CONDITIONS: Readonly<Record<string, readonly FormCondition[]>> = {
  "InboundTLSOptions.certificate": [WITHOUT_REALITY],
  "InboundTLSOptions.certificate_path": [WITHOUT_REALITY],
  "InboundTLSOptions.key": [WITHOUT_REALITY],
  "InboundTLSOptions.key_path": [WITHOUT_REALITY],
  "InboundTLSOptions.certificate_provider": [WITHOUT_REALITY],
  "InboundTLSOptions.ech": [WITHOUT_REALITY],
  "InboundTLSOptions.reality": [NOT_QUIC],
  "OutboundTLSOptions.reality": [NOT_QUIC],
  "OutboundTLSOptions.utls": [NOT_QUIC],
  "OutboundTLSOptions.ech": [WITHOUT_REALITY],
  "OutboundTLSOptions.fragment_fallback_delay": [isOn("fragment")],
  "OutboundTLSOptions.spoof_method": [isSet("spoof")],
  "VLESSUser.flow": VISION_NEEDS,
  "outbound/vless.flow": VISION_NEEDS,
  "inbound/vless.flow": VISION_NEEDS,
  "outbound/vless.multiplex": [{ path: ["flow"], not: [VISION_FLOW] }],
  "inbound/shadowsocks.password": [{ path: ["method"], not: ["none"] }],
  "outbound/shadowsocks.password": [{ path: ["method"], not: ["none"] }],
  "outbound/shadowsocks.plugin_opts": [isSet("plugin")],
  "inbound/shadowsocks.users": [{ path: ["method"], is: MULTI_USER_METHODS }],
  "inbound/shadowsocks.destinations": [{ path: ["method"], is: RELAY_METHODS }],
  "inbound/shadowsocks.managed": [{ path: ["method"], is: MULTI_USER_METHODS }],
  "inbound/shadowtls.password": [{ path: ["version"], is: [2] }],
  "inbound/shadowtls.users": [{ path: ["version"], is: [3] }],
  "inbound/shadowtls.handshake_for_server_name": [{ path: ["version"], is: [2, 3] }],
  "inbound/shadowtls.strict_mode": [{ path: ["version"], is: [3] }],
  "inbound/shadowtls.wildcard_sni": [{ path: ["version"], is: [3] }],
  "outbound/shadowtls.password": [{ path: ["version"], is: [2, 3] }],
  "outbound/naive.quic_congestion_control": [isOn("quic")],
  "outbound/naive.quic_session_receive_window": [isOn("quic")],
  "outbound/snell.obfs_host": [{ path: ["obfs_mode"], not: ["", "none"] }],
  "inbound/hysteria2.ignore_client_bandwidth": [{ path: ["up_mbps"], is: ["", 0] }, { path: ["down_mbps"], is: ["", 0] }]
};

/** tun settings that only do something together with the routes it sets up. */
const NEEDS_AUTO_ROUTE = /^(strict_route|auto_redirect|iproute2_|route_|(in|ex)clude_)/;

function commonConditions(owner: string, name: string, siblings: ReadonlySet<string>): readonly FormCondition[] {
  if (owner === "inbound/tun" && name !== "auto_route") {
    if (/^auto_redirect_|^exclude_mptcp$/.test(name)) return [isOn("auto_redirect")];
    if (NEEDS_AUTO_ROUTE.test(name)) return [isOn("auto_route")];
  }
  if (siblings.has("network_strategy") && (name === "network_type" || name === "fallback_network_type" || name === "fallback_delay") && siblings.has("detour")) return [isSet("network_strategy")];
  if (name === "tls_fragment_fallback_delay") return [isOn("tls_fragment")];
  if (name === "tls_spoof_method") return [isSet("tls_spoof")];
  // An object that is off is as good as absent.
  if (siblings.has("enabled") && name !== "enabled") return [isOn("enabled")];
  return [];
}

/** The page of the docs about a definition, and the headings its fields stand under. */
const DEFINITION_DOCS: Readonly<Record<string, readonly [page: string, sections: readonly (string | undefined)[], side?: "server" | "client"]>> = {
  InboundTLSOptions: ["shared/tls", [undefined], "server"],
  OutboundTLSOptions: ["shared/tls", [undefined, "ECH Fields"], "client"],
  InboundRealityOptions: ["shared/tls", ["Reality Fields"], "server"],
  OutboundRealityOptions: ["shared/tls", ["Reality Fields"], "client"],
  InboundECHOptions: ["shared/tls", ["ECH Fields"], "server"],
  OutboundECHOptions: ["shared/tls", ["ECH Fields"], "client"],
  InboundMultiplexOptions: ["shared/multiplex", [undefined]],
  OutboundMultiplexOptions: ["shared/multiplex", [undefined]],
  BrutalOptions: ["shared/tcp-brutal", [undefined]]
};

/** The page about the actions of a rule. It has a heading for each action. */
const ACTION_DOCS: Readonly<Record<string, string>> = { RuleAction: "route/rule_action", DNSRuleAction: "dns/rule_action" };

function forAction(context: Context, action: JsonValue | undefined): Context {
  const page = ACTION_DOCS[context.owner];
  if (page === undefined) return context;
  const own = typeof action === "string" ? action : "";
  return { ...context, docs: docsOf([page], "", [own, ...(own === "route" || own === "bypass" ? ["route-options"] : []), undefined]) };
}

/** Looks for what the docs say about a field on some pages, the most specific one first. */
export type DocsLookup = (path: string) => SingboxFieldFacts | undefined;

export function docsOf(pages: readonly string[], prefix = "", sections?: readonly (string | undefined)[], side?: "server" | "client"): DocsLookup {
  return (path) => {
    const wanted = prefix + path;
    for (const page of pages) {
      const facts = (singboxManifest.docs[page] ?? []).filter((item) => item.field === wanted && (!side || !item.side || item.side === side));
      const found = sections ? sections.map((section) => facts.find((item) => item.section === section)).find((item) => item !== undefined) : facts[0];
      if (found) return found;
    }
    return undefined;
  };
}

/** Where the docs say something else than the program does. */
const CORRECTIONS: Readonly<Record<string, SingboxFieldFacts>> = { listen: { field: "listen", default: DEFAULT_LISTEN } };

type Context = {
  readonly definitions: Readonly<Record<string, SchemaNode>>;
  /** Such as `inbound/vless` or `VLESSUser`. */
  readonly owner: string;
  readonly docs: DocsLookup;
  /** Definitions around this one, to stop where they repeat. */
  readonly inside: readonly string[];
};

function resolve(node: SchemaNode, context: Context): { readonly node: SchemaNode; readonly definition?: string } {
  let current = node;
  let definition: string | undefined;
  while (current.$ref?.startsWith(REF)) {
    definition = current.$ref.slice(REF.length);
    current = context.definitions[definition] ?? {};
  }
  return definition === undefined ? { node: current } : { node: current, definition };
}

/** Whether a schema is about objects, also through references. */
function isObject(node: SchemaNode, context: Context): boolean {
  const { node: target } = resolve(node, context);
  return target.type === "object" || target.allOf !== undefined || (target.oneOf?.some((item) => isObject(item, context)) ?? false);
}

function describeScalar(node: SchemaNode): Shape {
  const values = node.enum ?? ("const" in node && node.const !== undefined ? [node.const] : undefined);
  if (values) return { control: "select", options: values };
  const control: FormControl = node.type === "boolean" ? "switch" : node.type === "integer" || node.type === "number" ? "number" : "text";
  return {
    control,
    ...(node.examples ? { suggestions: node.examples } : {}),
    ...(node.format ? { format: node.format } : {}),
    ...(node.minimum === undefined ? {} : { minimum: node.minimum }),
    ...(node.maximum === undefined ? {} : { maximum: node.maximum }),
    ...(node["x-tag-reference"] ? { reference: node["x-tag-reference"] } : {})
  };
}

function describe(input: SchemaNode, context: Context, path: string): Shape {
  const { node, definition } = resolve(input, context);
  if (definition === "Duration" || definition === "UDPTimeout") return { control: "duration" };
  if (isObject(node, context) && !node.anyOf) return describeObject(node, definition, context, path);
  if (node.type === "array") {
    const inner = describe(node.items ?? {}, context, path);
    return inner.control === "object" ? { ...inner, control: "list" } : { ...inner, multiple: true };
  }
  if (!node.anyOf) return describeScalar(node);

  const single = node.anyOf.filter((item) => resolve(item, context).node.type !== "array");
  const lists = node.anyOf.filter((item) => resolve(item, context).node.type === "array");
  const objects = single.filter((item) => isObject(item, context));
  const plain = single.filter((item) => !isObject(item, context));
  if (objects[0]) {
    const shape = describe(objects[0], context, path);
    const simple = plain[0] ? describe(plain[0], context, path) : undefined;
    return { ...shape, ...(lists.length > 0 ? { control: "list" as const } : {}), ...(simple ? { shorthand: simple.control, ...(simple.reference ? { reference: simple.reference } : {}) } : {}) };
  }
  // sing-box also takes bytes as a list of numbers, which nobody writes by hand.
  const isBytes = lists.length === 1 && single.length === 1 && resolve(lists[0] as SchemaNode, context).node.items?.maximum === 255;
  const shapes = plain.map((item) => describe(item, context, path));
  const multiple = lists.length > 0 && !isBytes ? { multiple: true as const } : {};
  const best = shapes.find((shape) => shape.control === "duration") ?? shapes.find((shape) => shape.control === "select") ?? shapes.find((shape) => shape.control === "text") ?? shapes[0] ?? { control: "text" as const };
  if (shapes.length > 1 && best.control === "select") {
    // A number is allowed next to the known names.
    const { options, ...rest } = best;
    return { ...rest, control: "text", ...(options ? { suggestions: options } : {}), ...multiple };
  }
  return { ...best, ...multiple };
}

function describeObject(node: SchemaNode, definition: string | undefined, context: Context, path: string): Shape {
  if (definition !== undefined && context.inside.includes(definition)) return { control: "json", definition };
  const inner = definition === undefined ? { ...context, docs: (name: string) => context.docs(`${path}.${name}`) } : enterDefinition(definition, context, path);
  if (!node.properties && typeof node.additionalProperties === "object") {
    return { control: "map", value: { name: "", label: "", ...describe(node.additionalProperties, inner, "") }, ...(definition ? { definition } : {}) };
  }
  return { control: "object", fields: describeFields(node, inner), ...(definition ? { definition } : {}) };
}

function enterDefinition(definition: string, context: Context, path: string): Context {
  const known = DEFINITION_DOCS[definition];
  const own: DocsLookup = (name) => context.docs(`${path}.${name}`);
  const page = known ? docsOf([known[0]], "", known[1], known[2]) : definition === "V2RayTransport" ? docsOf(["shared/v2ray-transport"]) : () => undefined;
  return { ...context, owner: definition, inside: [...context.inside, definition], docs: (name) => own(name) ?? page(name) };
}

function branchesOf(node: SchemaNode, context: Context): SchemaNode[] {
  const { node: target } = resolve(node, context);
  return target.oneOf ? target.oneOf.flatMap((item) => branchesOf(item, context)) : [target];
}

/** The part of a branch that lists its fields. A rule also has the fields of its action, in a part of their own. */
function ownPart(branch: SchemaNode): SchemaNode {
  return branch.allOf?.find((part) => part.properties) ?? branch;
}

/** The field that tells the branches of a choice apart, and its values in each. */
function discriminator(branches: readonly SchemaNode[]): { readonly name: string; readonly values: readonly (readonly JsonValue[])[] } | undefined {
  for (const name of Object.keys(branches[0]?.properties ?? {})) {
    const values = branches.map((branch) => {
      const node = branch.properties?.[name];
      return node?.enum ?? (node?.const === undefined ? [] : [node.const]);
    });
    const all = values.flat();
    if (values.every((list) => list.length > 0) && new Set(all).size === all.length) return { name, values };
  }
  return undefined;
}

/** The fields of an object. Where an object has several forms, each field says for which one it is. */
export function describeFields(input: SchemaNode, context: Context): FormField[] {
  const { node } = resolve(input, context);
  if (node.allOf) return node.allOf.flatMap((part) => describeFields(part, part.$ref ? { ...enterDefinition(part.$ref.slice(REF.length), context, ""), inside: context.inside } : context));
  if (!node.oneOf) return fieldsOfBranch(node, context);

  const branches = branchesOf(node, context);
  const key = discriminator(branches.map(ownPart));
  if (!key) throw new Error(`The forms of ${context.owner} cannot be told apart.`);
  const merged: { field: FormField; text: string; values: JsonValue[]; count: number }[] = [];
  branches.forEach((branch, index) => {
    const values = key.values[index] ?? [];
    // Where the choice is optional, leaving it out means this form.
    const accepted = ownPart(branch).required?.includes(key.name) ? values : [...new Set<JsonValue>([...values, ""])];
    for (const field of branch.allOf ? describeFields(branch, context) : fieldsOfBranch(branch, forAction(context, values[0]))) {
      if (field.name === key.name) continue;
      const text = JSON.stringify(field);
      const same = merged.find((item) => item.text === text);
      if (same) {
        same.values.push(...accepted);
        same.count += 1;
      } else merged.push({ field, text, values: [...accepted], count: 1 });
    }
  });
  const isOptional = branches.some((branch) => !ownPart(branch).required?.includes(key.name));
  const options = [...new Set(key.values.flat())].filter((value) => value !== "");
  const choice = decorate(key.name, { control: "select", options }, context, new Set(), !isOptional);
  const rest = merged.map(({ field, values, count }) =>
    count === branches.length ? field : { ...field, visibleWhen: [{ path: [key.name], is: [...new Set(values)] }, ...(field.visibleWhen ?? [])] }
  );
  return [choice, ...rest];
}

function fieldsOfBranch(node: SchemaNode, context: Context): FormField[] {
  const names = new Set(Object.keys(node.properties ?? {}));
  return Object.entries(node.properties ?? {}).map(([name, property]) => decorate(name, describe(property, context, name), context, names, node.required?.includes(name) ?? false));
}

function decorate(name: string, shape: Shape, context: Context, siblings: ReadonlySet<string>, required: boolean): FormField {
  const facts = CORRECTIONS[name] ?? context.docs(name);
  const type = context.owner.split("/")[1] ?? context.owner;
  const conditions = [...commonConditions(context.owner, name, siblings), ...(CONDITIONS[`${context.owner}.${name}`] ?? [])];
  const isScalar = shape.control === "text";
  const suggestions = shape.suggestions ?? (isScalar ? SUGGESTIONS[name] : undefined);
  const generate = isScalar ? (GENERATORS[`${type}.${name}`] ?? GENERATORS[name]) : undefined;
  return {
    name,
    label: toLabel(name),
    ...shape,
    ...(isScalar && LONG_TEXT.has(name) ? { control: "textarea" as const } : {}),
    ...(suggestions ? { suggestions } : {}),
    ...(required || facts?.required ? { required: true as const } : {}),
    ...((isScalar && SECRET.test(name)) || (name === "key" && context.owner.includes("TLS")) || (name === "obfs" && isScalar) ? { secret: true as const } : {}),
    ...(facts?.default === undefined ? {} : { default: facts.default }),
    ...(facts?.since === undefined ? {} : { since: facts.since }),
    ...(facts?.deprecated === undefined ? {} : { deprecated: facts.deprecated }),
    ...(generate ? { generate } : {}),
    ...(conditions.length > 0 ? { visibleWhen: conditions } : {})
  };
}

export function createContext(version: string | undefined, owner: string, docs: DocsLookup): Context {
  const schema = getSingboxJsonSchema(version === undefined ? {} : { version });
  return { definitions: schema.$defs ?? {}, owner, docs, inside: [] };
}

/** The form of the entry with this type. A few types have several forms, which stay a choice. */
export function branchOfType(section: string, type: string, context: Context): SchemaNode | undefined {
  const node = context.definitions[section];
  const found = node?.oneOf?.find((item) => branchesOf(item, context).every((branch) => branch.properties?.type?.const === type));
  return found;
}
