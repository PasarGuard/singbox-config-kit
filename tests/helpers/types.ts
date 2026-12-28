import type { SingboxEndpointType, SingboxInboundType, SingboxOutboundType } from "../../src/core/types.js";
import type { DnsServerType } from "../../src/generators/index.js";
import { getSingboxJsonSchema } from "../../src/singbox/release.js";
import type { SchemaNode } from "../../src/singbox/schema-types.js";

/** The fixed `type` values of a union in the schema. */
export function typesOf(definition: string): string[] {
  const root = getSingboxJsonSchema();
  const resolve = (node: SchemaNode): SchemaNode => (node.$ref ? resolve(root.$defs?.[node.$ref.replace("#/$defs/", "")] as SchemaNode) : node);
  const walk = (input: SchemaNode): string[] => {
    const node = resolve(input);
    const own = node.properties?.type?.const;
    return typeof own === "string" ? [own] : [...(node.oneOf ?? []), ...(node.anyOf ?? []), ...(node.allOf ?? [])].flatMap(walk);
  };
  return [...new Set(walk(root.$defs?.[definition] as SchemaNode))].sort();
}

export const inboundTypes = typesOf("Inbound") as SingboxInboundType[];
export const outboundTypes = typesOf("Outbound") as SingboxOutboundType[];
export const endpointTypes = typesOf("Endpoint") as SingboxEndpointType[];
export const dnsServerTypes = typesOf("DNSServer") as Exclude<DnsServerType, undefined>[];
