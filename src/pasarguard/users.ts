import { asString } from "../core/json.js";
import type { JsonObject, SingboxInboundType } from "../core/types.js";
import { sectionItems } from "../singbox/access.js";

/** Inbound types whose users the panel provides, and the panel's name of the protocol. */
export const PANEL_PROTOCOLS = {
  vless: "vless",
  vmess: "vmess",
  trojan: "trojan",
  shadowsocks: "shadowsocks",
  hysteria2: "hysteria",
  tuic: "tuic",
  anytls: "anytls",
  naive: "naive"
} as const satisfies Partial<Record<SingboxInboundType, string>>;

export type ManagedInboundType = keyof typeof PANEL_PROTOCOLS;

/** Inbound types that get their users from the panel. */
export const managedInboundTypes = Object.keys(PANEL_PROTOCOLS) as readonly ManagedInboundType[];

/** Types node-pro can add users to. The panel leaves those out that are not in `managedInboundTypes`. */
export const nodeInboundTypes = [...managedInboundTypes, "hysteria", "shadowtls", "snell"] as const;

export function isManagedInboundType(type: string): type is ManagedInboundType {
  return Object.hasOwn(PANEL_PROTOCOLS, type);
}

/**
 * Tags node-pro must leave alone: the given ones, all inbounds of a type the panel does not manage, and all endpoints.
 * It is the list the panel sends with a core.
 */
export function getExcludedInbounds(config: JsonObject, excluded: Iterable<string> = []): string[] {
  const tags = new Set(excluded);
  for (const [, inbound] of sectionItems(config, "inbounds")) if (!isManagedInboundType(asString(inbound.type))) tags.add(asString(inbound.tag));
  for (const [, endpoint] of sectionItems(config, "endpoints")) tags.add(asString(endpoint.tag));
  tags.delete("");
  return [...tags].sort();
}

/** Tags of the inbounds that get users, which are the ones a host can use. */
export function getManagedInbounds(config: JsonObject, excluded: Iterable<string> = []): string[] {
  const left = new Set(getExcludedInbounds(config, excluded));
  return sectionItems(config, "inbounds")
    .map(([, inbound]) => asString(inbound.tag))
    .filter((tag) => tag !== "" && !left.has(tag));
}

/** Credentials as the panel stores them for a user. */
export type PanelCredentials = {
  readonly vless?: { readonly id?: string };
  readonly vmess?: { readonly id?: string };
  readonly trojan?: { readonly password?: string };
  readonly shadowsocks?: { readonly password?: string };
  readonly hysteria?: { readonly auth?: string };
};
