import { makeIssue } from "../core/issues.js";
import { parseCidr, parseIp, parseIpPort } from "../core/ip.js";
import { isJsonObject, joinPointer, sameJson } from "../core/json.js";
import type { Issue, JsonObject, JsonValue } from "../core/types.js";
import type { SchemaFormat, SchemaNode, TagKind } from "./schema-types.js";

/** A field that names something by its tag. */
export type TagReference = { readonly kind: TagKind; readonly path: string; readonly tag: string };

export type SchemaCheck = { readonly issues: Issue[]; readonly references: TagReference[] };

type Outcome = {
  readonly issues: Issue[];
  readonly references: TagReference[];
  /** Property names some part of the schema knows. */
  readonly known: Set<string>;
};

/** Upstream's own types that refuse an empty text. Other fields treat it as unset. */
const STRICT_ENUM_FIELDS = new Set(["network"]);

const FORMATS: Readonly<Record<SchemaFormat, { readonly test: (value: string) => boolean; readonly expected: string }>> = {
  ip: { test: (value) => parseIp(value) !== undefined, expected: "an IP address without a port or brackets" },
  cidr: { test: (value) => parseCidr(value) !== undefined, expected: "an address with a prefix length, such as 10.0.0.1/24" },
  "ip-or-cidr": { test: (value) => parseCidr(value) !== undefined || parseIp(value) !== undefined, expected: "an IP address or a network such as 10.0.0.0/8" },
  "ip-port": { test: parseIpPort, expected: "an IP address with a port, such as 1.2.3.4:53" },
  "memory-size": { test: (value) => /^\d+\s*(b|[kmgtpe]b?)\s*$/i.test(value), expected: "a size such as 64 MB" },
  "network-speed": {
    test: (value) => /^\d+\s*(Bps|[KMGTPE][bB]ps)\s*$/.test(value) || /^\d+\s*(b|[kmgtpe](i?b|i)?)\s*$/i.test(value),
    expected: "a speed such as 100 Mbps"
  }
};

function empty(): Outcome {
  return { issues: [], references: [], known: new Set() };
}

function merge(target: Outcome, source: Outcome): void {
  target.issues.push(...source.issues);
  target.references.push(...source.references);
  for (const name of source.known) target.known.add(name);
}

function jsonType(value: JsonValue): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "list";
  if (typeof value === "number") return Number.isInteger(value) ? "integer" : "number";
  return typeof value;
}

const TYPE_NAMES: Readonly<Record<string, string>> = {
  array: "a list",
  object: "an object",
  string: "text",
  integer: "a whole number",
  number: "a number",
  boolean: "true or false"
};

function matchesType(type: SchemaNode["type"], value: JsonValue): boolean {
  switch (type) {
    case undefined:
      return true;
    case "object":
      return isJsonObject(value);
    case "array":
      return Array.isArray(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    default:
      return typeof value === type;
  }
}

function quote(values: readonly JsonValue[]): string {
  const shown = values.slice(0, 12).map((value) => JSON.stringify(value));
  return values.length > shown.length ? `${shown.join(", ")} and ${values.length - shown.length} more` : shown.join(", ");
}

/** The closest known name, when a typo is likely. */
export function closestName(name: string, candidates: Iterable<string>): string | undefined {
  let best: { readonly name: string; readonly distance: number } | undefined;
  for (const candidate of candidates) {
    if (candidate.toLowerCase() === name.toLowerCase()) return candidate;
    let row = Array.from({ length: candidate.length + 1 }, (_, index) => index);
    for (let i = 1; i <= name.length; i += 1) {
      const next = [i];
      for (let j = 1; j <= candidate.length; j += 1) {
        const cost = name[i - 1] === candidate[j - 1] ? 0 : 1;
        next.push(Math.min((row[j] ?? 0) + 1, (next[j - 1] ?? 0) + 1, (row[j - 1] ?? 0) + cost));
      }
      row = next;
    }
    const distance = row[candidate.length] ?? Infinity;
    if (distance <= Math.max(1, Math.floor(name.length / 4)) && distance < (best?.distance ?? Infinity)) best = { name: candidate, distance };
  }
  return best?.name;
}

export class SchemaValidator {
  readonly #definitions: Readonly<Record<string, SchemaNode>>;

  constructor(private readonly root: SchemaNode) {
    this.#definitions = root.$defs ?? {};
  }

  check(value: JsonValue, path = ""): SchemaCheck {
    const { issues, references } = this.#check(this.root, value, path, "");
    return { issues, references };
  }

  /** Checks a part of a config, such as one inbound, against a definition. */
  checkDefinition(name: string, value: JsonValue, path = ""): SchemaCheck {
    const { issues, references } = this.#check({ $ref: `#/$defs/${name}` }, value, path, "");
    return { issues, references };
  }

  resolve(node: SchemaNode): SchemaNode {
    let current = node;
    while (current.$ref) {
      const next = this.#definitions[current.$ref.replace("#/$defs/", "")];
      if (!next) throw new Error(`Missing schema definition ${current.$ref}`);
      current = next;
    }
    return current;
  }

  /** `key` is the name of the field the value belongs to, also inside its list. */
  #check(input: SchemaNode, value: JsonValue, path: string, key: string): Outcome {
    const node = this.resolve(input);
    const outcome = empty();
    const fail = (code: string, message: string, suggestion?: string, at = path): void => {
      outcome.issues.push(makeIssue({ code, severity: "error", category: "schema", path: at, message, ...(suggestion ? { suggestion } : {}) }));
    };

    if (node.const !== undefined && !sameJson(node.const, value)) {
      fail("SBK_SCHEMA_VALUE", `Must be ${JSON.stringify(node.const)}.`);
      return outcome;
    }
    if (!matchesType(node.type, value)) {
      fail("SBK_SCHEMA_TYPE", `Must be ${TYPE_NAMES[node.type ?? ""] ?? node.type}, not ${jsonType(value)}.`);
      return outcome;
    }
    if (typeof value === "string") this.#checkString(node, value, key, fail);
    else if (node.enum && !node.enum.some((item) => sameJson(item, value))) fail("SBK_SCHEMA_VALUE", `Must be one of ${quote(node.enum)}.`);
    if (typeof value === "number") {
      if (node.minimum !== undefined && value < node.minimum) fail("SBK_SCHEMA_RANGE", `Must be ${node.minimum} or more.`);
      else if (node.maximum !== undefined && value > node.maximum) fail("SBK_SCHEMA_RANGE", `Must be ${node.maximum} or less.`);
    }
    const kind = node["x-tag-reference"];
    if (kind && typeof value === "string" && value !== "") outcome.references.push({ kind, path, tag: value });

    if (Array.isArray(value) && node.items) {
      const items = node.items;
      (value as readonly JsonValue[]).forEach((item, index) => {
        const child = this.#check(items, item, joinPointer(path, index), key);
        outcome.issues.push(...child.issues);
        outcome.references.push(...child.references);
      });
    }
    for (const part of node.allOf ?? []) merge(outcome, this.#check(part, value, path, key));
    const members = node.oneOf ?? node.anyOf;
    if (members) merge(outcome, this.#checkUnion(members, value, path, key));
    if (isJsonObject(value)) this.#checkObject(node, value, path, outcome, fail);
    return outcome;
  }

  #checkString(node: SchemaNode, value: string, key: string, fail: (code: string, message: string, suggestion?: string) => void): void {
    if (node.enum && !node.enum.includes(value) && !(value === "" && !STRICT_ENUM_FIELDS.has(key))) {
      const close = closestName(value, node.enum.filter((item): item is string => typeof item === "string"));
      fail("SBK_SCHEMA_VALUE", `Must be one of ${quote(node.enum)}.`, close === undefined ? undefined : `Did you mean ${JSON.stringify(close)}?`);
    }
    if (node.pattern !== undefined && !new RegExp(node.pattern).test(value)) {
      const duration = node.pattern.includes("ns|us");
      fail("SBK_SCHEMA_FORMAT", duration ? "Must be a duration such as 30s, 5m or 1h30m." : `Must match ${node.pattern}.`);
    }
    const format = node.format && FORMATS[node.format];
    if (format && !format.test(value)) fail("SBK_SCHEMA_FORMAT", `Must be ${format.expected}.`);
  }

  #checkObject(node: SchemaNode, value: JsonObject, path: string, outcome: Outcome, fail: (code: string, message: string, suggestion?: string, at?: string) => void): void {
    const properties = node.properties ?? {};
    const extra = node.additionalProperties;
    for (const name of node.required ?? []) {
      if (value[name] === undefined || value[name] === null) fail("SBK_SCHEMA_REQUIRED", `The field "${name}" is missing.`);
    }
    for (const [name, item] of Object.entries(value)) {
      if (item === undefined) continue;
      const at = joinPointer(path, name);
      const property = Object.hasOwn(properties, name) ? properties[name] : undefined;
      if (property || extra !== undefined) outcome.known.add(name);
      const child = property ?? (typeof extra === "object" ? extra : undefined);
      if (!property && extra === false) {
        this.#unknownField(name, Object.keys(properties), at, fail);
      } else if (child && item !== null) {
        // sing-box reads null as "not set".
        const result = this.#check(child, item, at, name);
        outcome.issues.push(...result.issues);
        outcome.references.push(...result.references);
      }
      if (node.propertyNames) outcome.issues.push(...this.#check(node.propertyNames, name, at, "").issues);
    }
    if (node.unevaluatedProperties === false) {
      for (const [name, item] of Object.entries(value)) {
        if (item !== undefined && !outcome.known.has(name)) this.#unknownField(name, this.#propertyNames(node, value), joinPointer(path, name), fail);
      }
    }
  }

  #unknownField(name: string, candidates: readonly string[], at: string, fail: (code: string, message: string, suggestion?: string, at?: string) => void): void {
    const close = closestName(name, candidates);
    fail("SBK_SCHEMA_UNKNOWN_FIELD", `sing-box does not know the field "${name}" here.`, close === undefined ? undefined : `Did you mean "${close}"?`, at);
  }

  /** The names an object may have, given the parts of a union it already matches. */
  #propertyNames(input: SchemaNode, value: JsonObject): string[] {
    const node = this.resolve(input);
    const members = (node.oneOf ?? node.anyOf ?? []).filter((member) => !this.#contradicts(member, value));
    return [...Object.keys(node.properties ?? {}), ...[...(node.allOf ?? []), ...members].flatMap((part) => this.#propertyNames(part, value))];
  }

  /**
   * Picks the member by its fixed values, such as `type`, so that an error names the wrong field of a VLESS inbound
   * instead of "none of 19 types matches". Several matching members are fine for sing-box, unlike for `oneOf`.
   */
  #checkUnion(members: readonly SchemaNode[], value: JsonValue, path: string, key: string): Outcome {
    const candidates = members.filter((member) => !this.#contradicts(member, value));
    if (candidates.length === 0) return this.#noCandidate(members, value, path);
    const outcomes = candidates.map((member) => this.#check(member, value, path, key));
    const valid = outcomes.filter((outcome) => outcome.issues.length === 0);
    if (valid.length > 0) {
      const [first = empty(), ...others] = valid;
      for (const other of others) for (const name of other.known) first.known.add(name);
      return first;
    }
    return outcomes.reduce((best, outcome) => (outcome.issues.length < best.issues.length ? outcome : best));
  }

  #noCandidate(members: readonly SchemaNode[], value: JsonValue, path: string): Outcome {
    const outcome = empty();
    const add = (code: string, at: string, message: string, suggestion?: string): void => {
      outcome.issues.push(makeIssue({ code, severity: "error", category: "schema", path: at, message, ...(suggestion ? { suggestion } : {}) }));
    };
    if (isJsonObject(value)) {
      const choices = new Map<string, JsonValue[]>();
      const collect = (input: SchemaNode): void => {
        const node = this.resolve(input);
        for (const [name, property] of Object.entries(node.properties ?? {})) {
          const allowed = property.const !== undefined ? [property.const] : undefined;
          if (allowed) choices.set(name, [...(choices.get(name) ?? []), ...allowed]);
        }
        [...(node.oneOf ?? []), ...(node.anyOf ?? []), ...(node.allOf ?? [])].forEach(collect);
      };
      members.forEach(collect);
      // The field that rules out every member, `type` before others.
      for (const [name, allowed] of [...choices].sort(([left], [right]) => Number(right === "type") - Number(left === "type"))) {
        const actual = value[name];
        const values = [...new Set(allowed)];
        if (actual === undefined || actual === null) {
          add("SBK_SCHEMA_REQUIRED", path, `The field "${name}" is missing. It is one of ${quote(values)}.`);
          return outcome;
        }
        if (!values.some((item) => sameJson(item, actual))) {
          const close = typeof actual === "string" ? closestName(actual, values.filter((item): item is string => typeof item === "string")) : undefined;
          for (const field of Object.keys(value)) outcome.known.add(field);
          add("SBK_SCHEMA_UNKNOWN_TYPE", joinPointer(path, name), `Unknown ${name} ${JSON.stringify(actual)}. It is one of ${quote(values)}.`, close === undefined ? undefined : `Did you mean ${JSON.stringify(close)}?`);
          return outcome;
        }
      }
    }
    const types = [...new Set(members.flatMap((member) => this.#types(member)))].map((type) => TYPE_NAMES[type] ?? type);
    add("SBK_SCHEMA_TYPE", path, `Must be ${types.join(" or ")}, not ${jsonType(value)}.`);
    return outcome;
  }

  #types(input: SchemaNode): string[] {
    const node = this.resolve(input);
    return node.type ? [node.type] : [...(node.oneOf ?? []), ...(node.anyOf ?? []), ...(node.allOf ?? [])].flatMap((member) => this.#types(member));
  }

  /** Whether the kind of value or a fixed field already rules the node out. */
  #contradicts(input: SchemaNode, value: JsonValue): boolean {
    const node = this.resolve(input);
    if (!matchesType(node.type, value)) return true;
    if (node.const !== undefined && !sameJson(node.const, value)) return true;
    if (isJsonObject(value)) {
      for (const [name, property] of Object.entries(node.properties ?? {})) {
        const fixed = property.const !== undefined ? [property.const] : name === "type" && property.enum ? property.enum : undefined;
        if (!fixed) continue;
        const actual = value[name];
        if (actual === undefined || actual === null ? node.required?.includes(name) : !fixed.some((item) => sameJson(item, actual))) return true;
      }
    }
    if (node.allOf?.some((part) => this.#contradicts(part, value))) return true;
    const members = node.oneOf ?? node.anyOf;
    return members !== undefined && members.every((member) => this.#contradicts(member, value));
  }
}

const validators = new Map<SchemaNode, SchemaValidator>();

export function validatorFor(schema: SchemaNode): SchemaValidator {
  let validator = validators.get(schema);
  if (!validator) {
    validator = new SchemaValidator(schema);
    validators.set(schema, validator);
  }
  return validator;
}
