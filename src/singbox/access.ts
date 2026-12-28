import { asList, asObject, asString, isJsonObject } from "../core/json.js";
import type { JsonObject, JsonValue } from "../core/types.js";
import type { Transport } from "./facts.js";

/** The objects of a list section, with their index in it. */
export function sectionItems(config: JsonObject, section: string): (readonly [number, JsonObject])[] {
  const items = config[section];
  if (!Array.isArray(items)) return [];
  return (items as readonly JsonValue[]).flatMap((item, index) => (isJsonObject(item) ? [[index, item] as const] : []));
}

/** The TLS settings when TLS is on. */
export function enabledTls(item: JsonObject): JsonObject | undefined {
  const tls = asObject(item.tls);
  return tls.enabled === true ? tls : undefined;
}

/** The REALITY settings when both TLS and REALITY are on. */
export function enabledReality(item: JsonObject): JsonObject | undefined {
  const reality = asObject(enabledTls(item)?.reality);
  return reality.enabled === true ? reality : undefined;
}

function networks(value: JsonValue | undefined, fallback: readonly Transport[]): readonly Transport[] {
  const named = asList(value).filter((item): item is Transport => item === "tcp" || item === "udp");
  return named.length > 0 ? named : fallback;
}

/** What a listener opens: TCP, UDP or both. Empty for inbounds without a port. */
export function listenTransports(item: JsonObject): readonly Transport[] {
  switch (asString(item.type)) {
    case "hysteria":
    case "hysteria2":
    case "tuic":
    case "wireguard":
    case "tailscale":
      return ["udp"];
    case "naive":
    case "direct":
    case "shadowsocks":
    case "tproxy":
      return networks(item.network, ["tcp", "udp"]);
    case "openvpn-server":
      return networks(item.network, ["udp"]);
    case "resolved":
      return ["tcp", "udp"];
    case "tun":
    case "cloudflared":
      return [];
    default:
      return asObject(item.transport).type === "quic" ? ["udp"] : ["tcp"];
  }
}

/** The first of `base`, `base-2`, `base-3` and so on that is free. */
export function freeTag(base: string, taken: Iterable<string>): string {
  const tags = new Set(taken);
  let tag = base;
  for (let number = 2; tags.has(tag); number += 1) tag = `${base}-${number}`;
  return tag;
}
