import type { JsonObject, JsonValue } from "./types.js";

export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export function sameJson(left: JsonValue | undefined, right: JsonValue | undefined): boolean {
  if (left === right) return true;
  if (Array.isArray(left) && Array.isArray(right)) {
    return left.length === right.length && left.every((item, index) => sameJson(item, right[index] as JsonValue));
  }
  if (!isJsonObject(left) || !isJsonObject(right)) return false;
  const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
  return [...keys].every((key) => sameJson(left[key], right[key]));
}

export function stableStringify(value: JsonValue): string {
  return JSON.stringify(sortJson(value), null, 2);
}

export function sortJson(value: JsonValue): JsonValue {
  if (Array.isArray(value)) return value.map(sortJson);
  if (!isJsonObject(value)) return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .flatMap((key) => {
        const child = value[key];
        return child === undefined ? [] : [[key, sortJson(child)]];
      })
  );
}

/** Escapes one JSON-pointer segment (RFC 6901): `~` becomes `~0` and `/` becomes `~1`. */
export function escapePointerSegment(key: string | number): string {
  return String(key).replace(/~/g, "~0").replace(/\//g, "~1");
}

/** The root is `""` inside the kit and shown as `/`. */
export function joinPointer(base: string, ...keys: readonly (string | number)[]): string {
  return keys.reduce<string>((path, key) => `${path}/${escapePointerSegment(key)}`, base);
}

/** The value as an object, or an empty one. */
export function asObject(value: unknown): JsonObject {
  return isJsonObject(value) ? value : {};
}

/** The value as a string, or an empty one. */
export function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** sing-box takes one value in place of a list of one. Unset is an empty list. */
export function asList(value: JsonValue | undefined): readonly JsonValue[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? (value as readonly JsonValue[]) : [value as JsonValue];
}

export function asStrings(value: JsonValue | undefined): string[] {
  return asList(value).filter((item): item is string => typeof item === "string");
}

/** Without the entries that are unset. An empty object, an empty text and `false` stay. */
export function compactObject<T extends Record<string, unknown>>(value: T): T {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined)) as T;
}

/** The value a JSON Pointer names. `""` and `/` are the root. */
export function getAtPointer(root: JsonValue, pointer: string): JsonValue | undefined {
  if (pointer === "" || pointer === "/") return root;
  let value: JsonValue | undefined = root;
  for (const segment of parsePointer(pointer)) {
    if (Array.isArray(value)) value = (value as readonly JsonValue[])[Number(segment)];
    else if (isJsonObject(value)) value = Object.hasOwn(value, segment) ? value[segment] : undefined;
    else return undefined;
  }
  return value;
}

export function parsePointer(pointer: string): string[] {
  return pointer.split("/").slice(1).map((segment) => segment.replace(/~1/g, "/").replace(/~0/g, "~"));
}
