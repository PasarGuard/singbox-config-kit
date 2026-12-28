import type { SingboxConfig } from "./generated-types.js";

export type JsonPrimitive = null | boolean | number | string;

export type JsonObject = {
  readonly [key: string]: JsonValue | undefined;
};

export type JsonArray = readonly JsonValue[];

export type JsonValue = JsonPrimitive | JsonObject | JsonArray;

export type IssueSeverity = "error" | "warning" | "info";

export type IssueCategory = "schema" | "reference" | "semantic" | "compatibility" | "security" | "import" | "node";

export type Issue = {
  readonly code: string;
  readonly severity: IssueSeverity;
  readonly category: IssueCategory;
  /** JSON Pointer (RFC 6901) of the value. Array indices start at 0. */
  readonly path: string;
  readonly message: string;
  readonly suggestion?: string;
  /** Upstream docs about it. */
  readonly url?: string;
};

/**
 * What the config is for. `sing-box` is the plain program. `pasarguard-node` is sing-box inside node-pro, which adds the
 * users itself and reads `flow` on VLESS inbounds.
 */
export type SingboxTarget = "sing-box" | "pasarguard-node";

export type VersionOptions = {
  /** Such as `1.14.10` or `v1.14.10`. The newest known release when left out. */
  readonly version?: string;
};

export type ValidateOptions = VersionOptions & {
  readonly target?: SingboxTarget;
  /** Tags of inbounds that node-pro must leave alone. Only for the target `pasarguard-node`. */
  readonly excludedInbounds?: readonly string[];
};

export type DiffEntry = {
  /** `moved`: the entries of a list are the same, but stand in another order. */
  readonly op: "added" | "removed" | "changed" | "moved";
  /** Points into the new config, for `removed` into the old one. */
  readonly path: string;
  readonly before?: JsonValue;
  readonly after?: JsonValue;
};

export type ExplainEntry = {
  readonly path: string;
  readonly title: string;
  readonly detail: string;
};

type Section<K extends keyof SingboxConfig> = NonNullable<SingboxConfig[K]> extends readonly (infer Item)[] ? Item : never;

export type SingboxInbound = Section<"inbounds">;
export type SingboxOutbound = Section<"outbounds">;
export type SingboxEndpoint = Section<"endpoints">;
export type SingboxService = Section<"services">;
export type SingboxInboundType = SingboxInbound["type"];
export type SingboxOutboundType = SingboxOutbound["type"];
export type SingboxEndpointType = SingboxEndpoint["type"];
export type InboundOf<T extends SingboxInboundType> = Extract<SingboxInbound, { readonly type: T }>;
export type OutboundOf<T extends SingboxOutboundType> = Extract<SingboxOutbound, { readonly type: T }>;

/** A VLESS inbound as node-pro takes it: `flow` there applies to all users. */
export type NodeVlessInbound = InboundOf<"vless"> & { readonly flow?: "" | "xtls-rprx-vision" };
