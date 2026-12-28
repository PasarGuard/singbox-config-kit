import { asObject, asString } from "../core/json.js";
import type { JsonObject, JsonValue, SingboxEndpointType, SingboxInboundType, SingboxOutboundType } from "../core/types.js";
import { getTypeName } from "../analyze/explain.js";
import {
  createDefaultDnsServer, createDefaultEndpoint, createDefaultInbound, createDefaultOutbound, createDefaultRouteRule, generatePassword, generateRealityKeyPair, generateRealityShortId, generateShadowsocksPassword, generateUuid,
  generateWireguardKeyPair, generateWireguardPresharedKey, type DnsServerType
} from "../generators/index.js";
import { isManagedInboundType } from "../pasarguard/users.js";
import { VISION_FLOW } from "../singbox/facts.js";
import { singboxManifest } from "../singbox/manifest.js";
import { branchOfType, createContext, describeFields, docsOf } from "./fields.js";
import type { FormCondition, FormField, FormGroup, FormMetadata, FormOptions } from "./types.js";

export type * from "./types.js";
export { toLabel } from "./fields.js";

const DOCS = "https://sing-box.sagernet.org/configuration";

function docsUrl(page: string): string {
  return `${DOCS}/${page}/`;
}

/** Shared pages whose fields go to a closed group of their own. */
const SHARED = [
  { id: "listen", label: "Listen options", page: "shared/listen" },
  { id: "dial", label: "Dial options", page: "shared/dial" },
  { id: "quic", label: "QUIC options", page: "shared/quic" },
  { id: "http2", label: "HTTP/2 options", page: "shared/http2" },
  { id: "udp-nat", label: "UDP NAT", page: "shared/udp-nat" }
] as const;

const OBJECT_GROUPS: Readonly<Record<string, { readonly label: string; readonly page: string }>> = {
  users: { label: "Users", page: "" },
  transport: { label: "Transport", page: "shared/v2ray-transport" },
  tls: { label: "TLS", page: "shared/tls" },
  multiplex: { label: "Multiplex", page: "shared/multiplex" }
};

const GENERAL = new Set(["type", "tag", "listen", "listen_port", "server", "server_port", "server_ports"]);

function pageFields(page: string): ReadonlySet<string> {
  return new Set((singboxManifest.docs[page] ?? []).map((item) => item.field));
}

function groupEntry(fields: readonly FormField[], ownPage: string, hasListener: boolean): FormGroup[] {
  const own = pageFields(ownPage);
  const isQuic = fields.some((field) => field.name === "initial_packet_size");
  const groups = new Map<string, { label: string; docs?: string; advanced?: true; fields: FormField[] }>();
  const put = (id: string, label: string, field: FormField, more: { docs?: string; advanced?: true } = {}): void => {
    const group = groups.get(id) ?? { label, ...more, fields: [] };
    group.fields.push(field);
    groups.set(id, group);
  };
  for (const field of fields) {
    const object = OBJECT_GROUPS[field.name];
    const shared = SHARED.filter((item) => item.id !== (hasListener ? "dial" : "listen"))
      // QUIC has the settings of HTTP/2 too, under the same names.
      .filter((item) => item.id !== (isQuic ? "http2" : ""))
      .find((item) => pageFields(item.page).has(field.name) || (isQuic && item.id === "quic" && pageFields("shared/http2").has(field.name)));
    if (GENERAL.has(field.name)) put("general", "General", field);
    else if (object) put(field.name, object.label, field, object.page === "" ? {} : { docs: docsUrl(object.page) });
    else if (own.has(field.name) || !shared) put("protocol", "Protocol", field, { docs: docsUrl(ownPage) });
    else put(shared.id, shared.label, field, { docs: docsUrl(shared.page), advanced: true });
  }
  const order = ["general", "protocol", "users", "transport", "tls", "multiplex", ...SHARED.map((item) => item.id)];
  return order.flatMap((id) => {
    const group = groups.get(id);
    return group ? [{ id, ...group }] : [];
  });
}

const cache = new Map<string, unknown>();

function remember<T>(key: string, create: () => T): T {
  if (!cache.has(key)) cache.set(key, create());
  return cache.get(key) as T;
}

type Kind = { readonly section: "Inbound" | "Outbound" | "Endpoint" | "DNSServer"; readonly folder: string };

function entryFields(kind: Kind, type: string, options: FormOptions): FormField[] {
  // The docs call the DNS server h3 by the name of the protocol.
  const page = `${kind.folder}/${type === "h3" ? "http3" : type}`;
  const listener = kind.section === "Inbound" || type === "openvpn-server";
  const context = createContext(options.version, `${kind.folder}/${type}`, docsOf([page, listener ? "shared/listen" : "shared/dial", "shared/quic", "shared/http2", "shared/udp-nat"]));
  const node = branchOfType(kind.section, type, context);
  if (!node) throw new Error(`sing-box has no ${kind.folder} of the type ${type}.`);
  const fields = describeFields(node, context);
  // The type is chosen before the form is there.
  return fields.map((field) => (field.name === "type" ? { ...field, control: "select" as const, options: [type], required: true as const } : field));
}

function entryMetadata(kind: Kind, type: string, options: FormOptions, createDefault: () => JsonObject, change: (fields: FormField[]) => FormField[] = (fields) => fields): FormMetadata {
  const groups = remember(JSON.stringify([kind.section, type, options.version, options.target]), () =>
    groupEntry(change(entryFields(kind, type, options)), `${kind.folder}/${type === "h3" ? "http3" : type}`, kind.section === "Inbound" || type === "openvpn-server")
  );
  return { type, label: getTypeName(type), docs: docsUrl(`${kind.folder}/${type === "h3" ? "http3" : type}`), groups, createDefault };
}

/** The fields of an inbound. For a node the users are left out where the panel adds them, and VLESS gets node-pro's `flow`. */
export function getInboundFormMetadata(type: SingboxInboundType, options: FormOptions = {}): FormMetadata {
  const isManaged = options.target === "pasarguard-node" && isManagedInboundType(type);
  const metadata = entryMetadata(
    { section: "Inbound", folder: "inbound" },
    type,
    options,
    () => createDefaultInbound(type, options.target ? { target: options.target } : {}) as unknown as JsonObject,
    (fields) => {
      if (!isManaged) return fields;
      const own = fields.filter((field) => field.name !== "users");
      const needs: FormCondition[] = [{ path: ["tls", "enabled"], from: "entry", is: [true] }, { path: ["transport", "type"], from: "entry", is: [""] }];
      return type === "vless" ? [...own, { name: "flow", label: "Flow", control: "select", options: ["", VISION_FLOW], visibleWhen: needs }] : own;
    }
  );
  return isManaged ? { ...metadata, managedUsers: true } : metadata;
}

export function getOutboundFormMetadata(type: SingboxOutboundType, options: FormOptions = {}): FormMetadata {
  return entryMetadata({ section: "Outbound", folder: "outbound" }, type, options, () => createDefaultOutbound(type) as unknown as JsonObject);
}

export function getEndpointFormMetadata(type: SingboxEndpointType, options: FormOptions = {}): FormMetadata {
  return entryMetadata({ section: "Endpoint", folder: "endpoint" }, type, options, () => createDefaultEndpoint(type) as unknown as JsonObject);
}

export function getDnsServerFormMetadata(type: Exclude<DnsServerType, undefined>, options: FormOptions = {}): FormMetadata {
  return entryMetadata({ section: "DNSServer", folder: "dns/server" }, type, options, () => createDefaultDnsServer(type) as unknown as JsonObject);
}

const RULE_GROUPS: readonly { readonly id: string; readonly label: string; readonly test: RegExp }[] = [
  { id: "destination", label: "Destination", test: /^(domain|ip_|port|rule_set|clash_mode|query_|response_|match_response|geo)/ },
  { id: "source", label: "Source", test: /^(source_|inbound$|auth_user$|user|process_|package_name|preferred_by)/ },
  { id: "network", label: "Network", test: /^(network|protocol|client$|wifi_|interface_address|default_interface_address)/ }
];

function ruleMetadata(section: "Rule" | "DNSRule", folder: "route" | "dns", options: FormOptions, createDefault: () => JsonObject): FormMetadata {
  const groups = remember(JSON.stringify([section, options.version]), () => {
    const context = createContext(options.version, section, docsOf([`${folder}/rule`]));
    const all = describeFields(context.definitions[section] ?? {}, context);
    const actions = new Set(describeFields(context.definitions[`${section}Action`] ?? {}, context).map((field) => field.name));
    // From the action on, all fields belong to it. `network_type` is a condition in one place and an option in the other.
    const start = all.findIndex((field) => field.name === "action");
    const isAction = (field: FormField, index: number): boolean => index >= start && actions.has(field.name);
    const conditions = all.filter((field, index) => !isAction(field, index));
    const result: FormGroup[] = [
      { id: "general", label: "General", fields: conditions.filter((field) => !RULE_GROUPS.some((group) => group.test.test(field.name))) },
      ...RULE_GROUPS.map(({ id, label, test }) => ({ id, label, fields: conditions.filter((field) => test.test(field.name)) })),
      { id: "action", label: "Action", docs: docsUrl(`${folder}/rule_action`), fields: all.filter(isAction) }
    ];
    return result.filter((group) => group.fields.length > 0);
  });
  return { type: folder === "dns" ? "dns-rule" : "route-rule", label: folder === "dns" ? "DNS rule" : "Route rule", docs: docsUrl(`${folder}/rule`), groups, createDefault };
}

export function getRouteRuleFormMetadata(options: FormOptions = {}): FormMetadata {
  return ruleMetadata("Rule", "route", options, () => createDefaultRouteRule() as unknown as JsonObject);
}

export function getDnsRuleFormMetadata(options: FormOptions = {}): FormMetadata {
  return ruleMetadata("DNSRule", "dns", options, () => ({ domain_suffix: ["example.com"], action: "route", server: "" }));
}

/** The fields of a definition of the schema, such as the one a `json` field names. */
export function getDefinitionFields(definition: string, options: Pick<FormOptions, "version"> = {}): readonly FormField[] {
  return remember(JSON.stringify(["definition", definition, options.version]), () => {
    const context = createContext(options.version, definition, () => undefined);
    const node = context.definitions[definition];
    if (!node) throw new Error(`The schema has no ${definition}.`);
    return describeFields(node, { ...context, inside: [definition] });
  });
}

/** All fields of a form, without the groups. */
export function listFormFields(metadata: FormMetadata): readonly FormField[] {
  return metadata.groups.flatMap((group) => group.fields);
}

function valueAt(value: JsonValue | undefined, path: readonly string[]): JsonValue {
  const found = path.reduce<JsonValue | undefined>((current, name) => asObject(current)[name], value);
  return found === undefined || found === null || found === false ? (found === false ? false : "") : found;
}

/**
 * Whether a field matters for the values so far. `parent` is the object the field is in, and `entry` the inbound,
 * outbound or rule around it. They are the same for the fields of the entry itself.
 */
export function isFieldVisible(field: FormField, parent: JsonObject, entry: JsonObject = parent): boolean {
  return (field.visibleWhen ?? []).every(({ path, from, is, not }) => {
    const value = valueAt(from === "entry" ? entry : parent, path);
    return (is === undefined || is.includes(value)) && !(not?.includes(value) ?? false);
  });
}

/** Removes what the form does not show, such as the options of a transport that is no longer chosen. */
export function dropHiddenFields(metadata: FormMetadata, value: JsonObject): JsonObject {
  const clean = (fields: readonly FormField[], object: JsonObject, entry: JsonObject): JsonObject =>
    Object.fromEntries(
      Object.entries(object).flatMap(([name, item]) => {
        const known = fields.filter((field) => field.name === name);
        const field = known.find((candidate) => isFieldVisible(candidate, object, entry));
        // Fields the form does not know are not its business.
        if (known.length === 0) return [[name, item]];
        if (!field) return [];
        if (field.fields && field.control === "object" && typeof item === "object" && item !== null && !Array.isArray(item)) return [[name, clean(field.fields, item as JsonObject, entry)]];
        if (field.fields && field.control === "list" && Array.isArray(item)) return [[name, item.map((row: JsonValue) => (typeof row === "object" && row !== null && !Array.isArray(row) ? clean(field.fields ?? [], row as JsonObject, entry) : row))]];
        return [[name, item]];
      })
    );
  return clean(listFormFields(metadata), value, value);
}

/** Makes up a value for fields with `generate`. `entry` is needed for the method of Shadowsocks. */
export function createFieldValue(field: FormField, entry: JsonObject = {}): string | undefined {
  switch (field.generate) {
    case undefined:
      return undefined;
    case "uuid":
      return generateUuid();
    case "password":
      return generatePassword();
    case "shadowsocks-password":
      return generateShadowsocksPassword(asString(entry.method));
    case "reality-private-key":
      return generateRealityKeyPair().privateKey;
    case "reality-short-id":
      return generateRealityShortId();
    case "wireguard-private-key":
      return generateWireguardKeyPair().privateKey;
    case "wireguard-preshared-key":
      return generateWireguardPresharedKey();
  }
}
