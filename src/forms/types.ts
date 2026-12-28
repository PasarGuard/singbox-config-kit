import type { JsonObject, JsonValue, SingboxTarget } from "../core/types.js";
import type { TagKind } from "../singbox/schema-types.js";

/**
 * - `text`, `number`, `switch`, `duration`: one value. A duration is text such as `1m30s`.
 * - `textarea`: text of several lines, such as a certificate.
 * - `select`: one of `options`.
 * - `object`: the fields in `fields`.
 * - `list`: several objects with the fields in `fields`.
 * - `map`: free names, each with a value like `value` describes.
 * - `json`: the kit describes the inside only on request, because it repeats. Use getDefinitionFields(definition).
 */
export type FormControl = "text" | "textarea" | "number" | "switch" | "duration" | "select" | "object" | "list" | "map" | "json";

/** True when the value at the path is one of `is`, or none of `not`. Nothing counts as "". */
export type FormCondition = {
  /** From the object the field is in, or from the entry itself with `from: "entry"`. */
  readonly path: readonly string[];
  readonly from?: "entry";
  readonly is?: readonly JsonValue[];
  readonly not?: readonly JsonValue[];
};

export type FormField = {
  readonly name: string;
  /** The name in English words, such as "Server name". */
  readonly label: string;
  readonly control: FormControl;
  /** Takes one value or a list of them. */
  readonly multiple?: true;
  readonly options?: readonly JsonValue[];
  /** Common values of a field that takes others too. */
  readonly suggestions?: readonly JsonValue[];
  /** The field holds the tag of one of these. */
  readonly reference?: TagKind;
  readonly format?: string;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly required?: true;
  /** A password or key: show it only on request. */
  readonly secret?: true;
  /** What sing-box uses when the field is empty, as its docs state it. */
  readonly default?: string;
  /** The version that added the field, when the docs name one. */
  readonly since?: string;
  readonly deprecated?: string;
  readonly fields?: readonly FormField[];
  /** A plain value that may stand in place of the object. */
  readonly shorthand?: FormControl;
  readonly value?: FormField;
  readonly definition?: string;
  /** Show the field only when all of these hold. Otherwise sing-box ignores or refuses it. */
  readonly visibleWhen?: readonly FormCondition[];
  /** What createFieldValue can make up for this field. */
  readonly generate?: FormGenerator;
};

export type FormGenerator = "uuid" | "password" | "shadowsocks-password" | "reality-private-key" | "reality-short-id" | "wireguard-private-key" | "wireguard-preshared-key";

export type FormGroup = {
  readonly id: string;
  readonly label: string;
  /** Rarely needed. Start closed. */
  readonly advanced?: true;
  readonly docs?: string;
  readonly fields: readonly FormField[];
};

export type FormMetadata = {
  readonly type: string;
  readonly label: string;
  /** The page about this type. */
  readonly docs: string;
  /** The panel adds the users of this inbound, so the form has no field for them. */
  readonly managedUsers?: true;
  readonly groups: readonly FormGroup[];
  /** A fresh entry that works, with new keys. */
  readonly createDefault: () => JsonObject;
};

export type FormOptions = { readonly version?: string; readonly target?: SingboxTarget };
