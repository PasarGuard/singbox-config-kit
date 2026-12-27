import type { SchemaNode } from "../src/singbox/schema-types.js";

const INDENT = "  ";

function same(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

/** "One value or a list of them", which sing-box takes for most lists. */
export function listableItem(node: SchemaNode): SchemaNode | undefined {
  const [single, list] = node.anyOf ?? [];
  return node.anyOf?.length === 2 && single && list?.type === "array" && same(list.items, single) ? single : undefined;
}

function union(types: readonly string[]): string {
  return [...new Set(types)].join(" | ");
}

function typeOf(node: SchemaNode, depth: number): string {
  if (node.$ref) return node.$ref.replace("#/$defs/", "");
  if (node.const !== undefined) return JSON.stringify(node.const);
  const item = listableItem(node);
  if (item) return `Listable<${typeOf(item, depth)}>`;
  const members = node.oneOf ?? node.anyOf;
  if (members && !node.properties) return union(members.map((member) => typeOf(member, depth)));
  if (node.allOf) return node.allOf.map((part) => (part.oneOf || part.anyOf ? `(${typeOf(part, depth)})` : typeOf(part, depth))).join(" & ");
  if (node.enum) return union(node.enum.map((value) => JSON.stringify(value)));
  switch (node.type) {
    case "string":
      return "string";
    case "integer":
    case "number":
      return "number";
    case "boolean":
      return "boolean";
    case "array": {
      const element = node.items ? typeOf(node.items, depth) : "JsonValue";
      return `readonly ${/[|&]/.test(element) ? `(${element})` : element}[]`;
    }
    case "object":
      return objectType(node, depth);
    default:
      return "JsonValue";
  }
}

function objectType(node: SchemaNode, depth: number): string {
  const entries = Object.entries(node.properties ?? {});
  const extra = node.additionalProperties;
  if (entries.length === 0) {
    return typeof extra === "object" ? `Readonly<Record<string, ${typeOf(extra, depth)}>>` : "Readonly<Record<string, never>>";
  }
  const pad = INDENT.repeat(depth + 1);
  const required = new Set(node.required ?? []);
  const lines = entries.map(([name, child]) => {
    const key = /^[a-z_$][\w$]*$/i.test(name) ? name : JSON.stringify(name);
    return `${pad}readonly ${key}${required.has(name) ? "" : "?"}: ${typeOf(child, depth + 1)};`;
  });
  return `{\n${lines.join("\n")}\n${INDENT.repeat(depth)}}`;
}

export function typesFromSchema(schema: SchemaNode): string {
  const definitions = Object.entries(schema.$defs ?? {}).map(([name, node]) => `export type ${name.replace(/\W/g, "_")} = ${typeOf(node, 0)};`);
  return [
    'import type { JsonValue } from "./types.js";',
    "/** sing-box takes one value in place of a list of one. */\nexport type Listable<T> = T | readonly T[];",
    `export type SingboxConfig = ${objectType(schema, 0)};`,
    ...definitions
  ].join("\n\n") + "\n";
}
