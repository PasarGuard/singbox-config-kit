import { describe, expect, test } from "bun:test";
import type { JsonObject, JsonValue } from "../src/core/types.js";
import {
  createFieldValue, dropHiddenFields, getDefinitionFields, getDnsRuleFormMetadata, getDnsServerFormMetadata, getEndpointFormMetadata, getInboundFormMetadata, getOutboundFormMetadata, getRouteRuleFormMetadata, isFieldVisible, listFormFields, toLabel,
  type FormField, type FormMetadata
} from "../src/forms/index.js";
import { getSingboxJsonSchema, type SchemaNode } from "../src/singbox/index.js";
import { validateInboundDraft, validateOutboundDraft } from "../src/validate/index.js";
import { dnsServerTypes, endpointTypes, inboundTypes, outboundTypes } from "./helpers/types.js";

const definitions = getSingboxJsonSchema().$defs ?? {};

const entries: (readonly [string, string, string, FormMetadata])[] = [
  ...inboundTypes.map((type) => ["Inbound", type, `inbound ${type}`, getInboundFormMetadata(type)] as const),
  ...outboundTypes.map((type) => ["Outbound", type, `outbound ${type}`, getOutboundFormMetadata(type)] as const),
  ...endpointTypes.map((type) => ["Endpoint", type, `endpoint ${type}`, getEndpointFormMetadata(type)] as const),
  ...dnsServerTypes.map((type) => ["DNSServer", type, `DNS server ${type}`, getDnsServerFormMetadata(type)] as const)
];
const rules = [["route rule", getRouteRuleFormMetadata()], ["DNS rule", getDnsRuleFormMetadata()]] as const;
const all = [...entries.map(([, , name, metadata]) => [name, metadata] as const), ...rules];

/** Names of all properties the schema has for a type, from every form it can take. */
function schemaNames(section: string, type: string): string[] {
  const branches = (node: SchemaNode): SchemaNode[] => node.oneOf?.flatMap(branches) ?? [node];
  return [...new Set(branches(definitions[section] ?? {}).filter((node) => node.properties?.type?.const === type).flatMap((node) => Object.keys(node.properties ?? {})))].sort();
}

function walk(fields: readonly FormField[], visit: (field: FormField, siblings: readonly FormField[], trail: string) => void, trail = ""): void {
  for (const field of fields) {
    const here = `${trail}/${field.name}`;
    visit(field, fields, here);
    if (field.fields) walk(field.fields, visit, here);
    if (field.value?.fields) walk(field.value.fields, visit, `${here}/*`);
  }
}

function find(metadata: FormMetadata, path: string): FormField {
  let fields = listFormFields(metadata);
  let field: FormField | undefined;
  for (const name of path.split(".")) {
    field = fields.find((item) => item.name === name);
    fields = field?.fields ?? [];
  }
  if (!field) throw new Error(`no field ${path}`);
  return field;
}

describe("every form", () => {
  test("has the fields of the schema, each in one group", () => {
    for (const [section, type, name, metadata] of entries) {
      const names = listFormFields(metadata).map((field) => field.name);
      expect([name, [...new Set(names)].sort()]).toEqual([name, schemaNames(section, type)]);
      expect(new Set(metadata.groups.map((group) => group.id)).size).toBe(metadata.groups.length);
      expect(metadata.docs).toMatch(/^https:\/\/sing-box\.sagernet\.org\/configuration\/[\w/-]+\/$/);
    }
  });

  test("of a rule has the fields of the rule and of its action", () => {
    const names = (node: SchemaNode): string[] => [...Object.keys(node.properties ?? {}), ...[...(node.oneOf ?? []), ...(node.allOf ?? [])].flatMap(names), ...(node.$ref ? names(definitions[node.$ref.replace("#/$defs/", "")] ?? {}) : [])];
    for (const [definition, metadata] of [["Rule", getRouteRuleFormMetadata()], ["DNSRule", getDnsRuleFormMetadata()]] as const) {
      expect([...new Set(listFormFields(metadata).map((field) => field.name))].sort()).toEqual([...new Set(names(definitions[definition] ?? {}))].sort());
    }
  });

  test("has conditions about fields that exist", () => {
    for (const [name, metadata] of all) {
      const top = listFormFields(metadata);
      walk(top, (field, siblings, trail) => {
        for (const condition of field.visibleWhen ?? []) {
          let fields = condition.from === "entry" ? top : siblings;
          // TLS is the same for all types, and not all have a transport or REALITY.
          if (condition.from === "entry" && !fields.some((item) => item.name === condition.path[0])) continue;
          for (const step of condition.path) {
            const next = fields.find((item) => item.name === step);
            expect([name, trail, step, next !== undefined]).toEqual([name, trail, step, true]);
            const { options } = next as FormField;
            if (options) for (const value of condition.is ?? []) if (value !== "") expect([name, trail, options.includes(value)]).toEqual([name, trail, true]);
            fields = next?.fields ?? [];
          }
        }
      });
    }
  });

  test("describes each field completely", () => {
    for (const [name, metadata] of all) {
      walk(listFormFields(metadata), (field, _, trail) => {
        const complete = field.label !== "" && (field.control !== "select" || (field.options?.length ?? 0) > 0) && (field.control !== "object" || field.fields !== undefined) && (field.control !== "map" || field.value !== undefined) && (field.control !== "json" || getDefinitionFields(field.definition ?? "").length > 0);
        expect([name, trail, complete]).toEqual([name, trail, true]);
      });
    }
  });

  test("shows everything its default has", () => {
    for (const [name, metadata] of all) {
      const value = metadata.createDefault();
      expect([name, dropHiddenFields(metadata, value)]).toEqual([name, value]);
      const known = new Set(listFormFields(metadata).map((field) => field.name));
      expect([name, Object.keys(value).filter((key) => !known.has(key))]).toEqual([name, []]);
    }
  });
});

describe("details", () => {
  test("VLESS inbound", () => {
    const metadata = getInboundFormMetadata("vless");
    expect(metadata.groups.map((group) => group.id)).toEqual(["general", "users", "transport", "tls", "multiplex", "listen"]);
    expect(find(metadata, "listen_port")).toMatchObject({ control: "number", minimum: 0, maximum: 65535, label: "Listen port" });
    expect(find(metadata, "users")).toMatchObject({ control: "list" });
    expect(find(metadata, "users.uuid")).toMatchObject({ generate: "uuid", required: true });
    expect(find(metadata, "tls.reality.private_key")).toMatchObject({ secret: true, generate: "reality-private-key", required: true });
    expect(find(metadata, "tls.alpn")).toMatchObject({ multiple: true, suggestions: ["http/1.1", "h2", "h3"] });
    expect(find(metadata, "tls.handshake_timeout")).toMatchObject({ control: "duration", default: "15s", since: "1.14.0" });
    expect(find(metadata, "transport.type")).toMatchObject({ control: "select", options: ["http", "ws", "quic", "grpc", "httpupgrade"] });
    expect(find(metadata, "tls.certificate").control).toBe("textarea");
    expect(find(metadata, "detour").reference).toBe("inbound");
    expect(find(getOutboundFormMetadata("vless"), "detour").reference).toBe("outbound");
  });

  test("on a node the panel adds the users", () => {
    const metadata = getInboundFormMetadata("vless", { target: "pasarguard-node" });
    expect(metadata.managedUsers).toBe(true);
    expect(() => find(metadata, "users")).toThrow();
    expect(find(metadata, "flow").options).toEqual(["", "xtls-rprx-vision"]);
    expect(find(getInboundFormMetadata("mixed", { target: "pasarguard-node" }), "users").control).toBe("list");
    expect(getInboundFormMetadata("vless").managedUsers).toBeUndefined();
  });

  test("a field with several forms", () => {
    const outbound = getOutboundFormMetadata("trojan");
    expect(find(outbound, "domain_resolver")).toMatchObject({ control: "object", shorthand: "text", reference: "dns_server" });
    const version = find(getInboundFormMetadata("snell"), "version");
    expect(version.options).toEqual([5, 6]);
    expect(find(getInboundFormMetadata("hysteria2"), "masquerade")).toMatchObject({ control: "object", shorthand: "text" });
    expect(find(getRouteRuleFormMetadata(), "rules")).toMatchObject({ control: "list" });
  });

  test("visibility follows the values", () => {
    const visible = (metadata: FormMetadata, path: string, entry: JsonObject): boolean => {
      const parent = path.split(".").slice(0, -1).reduce<JsonValue>((value, name) => (value as JsonObject)[name] ?? {}, entry) as JsonObject;
      return isFieldVisible(find(metadata, path), parent, entry);
    };
    const vless = getInboundFormMetadata("vless", { target: "pasarguard-node" });
    expect(visible(vless, "flow", { tls: { enabled: true } })).toBe(true);
    expect(visible(vless, "flow", {})).toBe(false);
    expect(visible(vless, "flow", { tls: { enabled: true }, transport: { type: "ws" } })).toBe(false);
    expect(visible(vless, "tls.server_name", { tls: { enabled: false } })).toBe(false);
    expect(visible(vless, "tls.certificate_path", { tls: { enabled: true } })).toBe(true);
    expect(visible(vless, "tls.certificate_path", { tls: { enabled: true, reality: { enabled: true } } })).toBe(false);
    expect(visible(vless, "tls.reality", { type: "vless", tls: { enabled: true } })).toBe(true);
    expect(visible(getInboundFormMetadata("tuic"), "tls.reality", { type: "tuic", tls: { enabled: true } })).toBe(false);
    expect(visible(getInboundFormMetadata("shadowsocks"), "users", { method: "2022-blake3-chacha20-poly1305" })).toBe(false);
    expect(visible(getInboundFormMetadata("shadowsocks"), "users", { method: "2022-blake3-aes-128-gcm" })).toBe(true);
    const route = getRouteRuleFormMetadata();
    expect(visible(route, "outbound", {})).toBe(true);
    expect(visible(route, "outbound", { action: "reject" })).toBe(false);
    expect(visible(route, "sniffer", { action: "sniff" })).toBe(true);
  });

  test("hidden values can be dropped", () => {
    const metadata = getInboundFormMetadata("vless");
    const value = { type: "vless", listen_port: 1, own: 1, tls: { enabled: true, key_path: "/k", reality: { enabled: true, short_id: "ab" } }, transport: { type: "ws", path: "/a", service_name: "b" }, multiplex: { enabled: false, padding: true } };
    expect(dropHiddenFields(metadata, value)).toEqual({ type: "vless", listen_port: 1, own: 1, tls: { enabled: true, reality: { enabled: true, short_id: "ab" } }, transport: { type: "ws", path: "/a" }, multiplex: { enabled: false } });
  });

  test("made up values are valid", () => {
    for (const [metadata, validate] of [...inboundTypes.map((type) => [getInboundFormMetadata(type), validateInboundDraft] as const), ...outboundTypes.map((type) => [getOutboundFormMetadata(type), validateOutboundDraft] as const)]) {
      const value = metadata.createDefault();
      for (const field of listFormFields(metadata)) if (field.generate && value[field.name] !== undefined) (value as Record<string, JsonValue>)[field.name] = createFieldValue(field, value) ?? "";
      expect([metadata.type, validate(value).filter((issue) => issue.severity === "error").map((issue) => issue.code)]).toEqual([metadata.type, metadata.type === "cloudflared" ? ["SBK_CLOUDFLARED_TOKEN"] : []]);
    }
  });

  test("labels", () => {
    expect(["server_name", "tls", "up_mbps", "inet4_bind_address", "alterId", "authenticated_length"].map(toLabel)).toEqual(["Server name", "TLS", "Up (Mbps)", "IPv4 bind address", "Alter ID", "Authenticated length"]);
  });

  test("unknown types are refused", () => {
    expect(() => getInboundFormMetadata("nope" as "vless")).toThrow("sing-box has no inbound of the type nope.");
  });
});
