import type { JsonValue } from "../core/types.js";

/** The JSON Schema keywords sing-box uses to describe itself, and `format`, which the generator adds. */
export type SchemaNode = {
  readonly $schema?: string;
  readonly $id?: string;
  readonly $ref?: string;
  readonly $defs?: Readonly<Record<string, SchemaNode>>;
  readonly type?: "object" | "array" | "string" | "integer" | "number" | "boolean";
  readonly const?: JsonValue;
  readonly enum?: readonly JsonValue[];
  readonly pattern?: string;
  readonly format?: SchemaFormat;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly items?: SchemaNode;
  readonly properties?: Readonly<Record<string, SchemaNode>>;
  readonly required?: readonly string[];
  readonly propertyNames?: SchemaNode;
  readonly additionalProperties?: boolean | SchemaNode;
  readonly unevaluatedProperties?: boolean;
  readonly allOf?: readonly SchemaNode[];
  readonly anyOf?: readonly SchemaNode[];
  readonly oneOf?: readonly SchemaNode[];
  readonly deprecated?: boolean;
  readonly examples?: readonly JsonValue[];
  readonly "x-tag-reference"?: TagKind;
};

export type SchemaFormat = "ip" | "cidr" | "ip-or-cidr" | "ip-port" | "memory-size" | "network-speed";

/** What the tag in a field names. */
export type TagKind =
  | "inbound"
  | "outbound"
  | "dns_server"
  | "rule_set"
  | "http_client"
  | "certificate_provider"
  | "network_namespace";

export type SingboxRelease = {
  readonly tag: string;
  readonly version: string;
  readonly published: string;
  /** Index into the distinct schemas. */
  readonly schema: number;
};

/** Something sing-box still accepts, and the version that will stop doing so. */
export type SingboxNotice = {
  readonly id: string;
  readonly description: string;
  readonly deprecated: string;
  readonly removal: string;
  readonly url?: string;
};

/** What the docs state about a field, without their text. */
export type SingboxFieldFacts = {
  readonly field: string;
  /** Heading the field stands under, when it is not the main list of the page. */
  readonly section?: string;
  readonly side?: "server" | "client";
  readonly required?: true;
  readonly default?: string;
  readonly since?: string;
  readonly deprecated?: string;
  readonly removed?: string;
};

export type SingboxManifest = {
  readonly module: string;
  readonly buildTags: readonly string[];
  readonly releases: readonly SingboxRelease[];
  readonly notices: readonly SingboxNotice[];
  /** By docs page, such as `inbound/vless`. */
  readonly docs: Readonly<Record<string, readonly SingboxFieldFacts[]>>;
};
