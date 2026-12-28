import type { SingboxConfig } from "../core/generated-types.js";
import { asString } from "../core/json.js";
import type { JsonObject, SingboxInbound, SingboxInboundType, SingboxTarget } from "../core/types.js";
import { createBaseConfig, createDefaultInbound, defaultReality, defaultTls, type InboundDefaults } from "../generators/defaults.js";
import { listenTransports, sectionItems } from "../singbox/access.js";
import { VISION_FLOW, type Transport } from "../singbox/facts.js";

type Preset = { readonly id: string; readonly label: string; readonly type: SingboxInboundType; readonly port: number; readonly transports: readonly Transport[] };

/** Ready-made inbounds. Labels are names of products and protocols, so they need no translation. */
export const singboxPresets = [
  { id: "vless-reality", label: "VLESS REALITY Vision", type: "vless", port: 443, transports: ["tcp"] },
  { id: "vless-ws", label: "VLESS WebSocket TLS", type: "vless", port: 8443, transports: ["tcp"] },
  { id: "vmess", label: "VMess TCP", type: "vmess", port: 8080, transports: ["tcp"] },
  { id: "trojan", label: "Trojan TLS", type: "trojan", port: 2083, transports: ["tcp"] },
  { id: "shadowsocks", label: "Shadowsocks 2022", type: "shadowsocks", port: 8388, transports: ["tcp", "udp"] },
  { id: "hysteria2", label: "Hysteria2", type: "hysteria2", port: 443, transports: ["udp"] },
  { id: "tuic", label: "TUIC", type: "tuic", port: 8443, transports: ["udp"] },
  { id: "anytls", label: "AnyTLS", type: "anytls", port: 2087, transports: ["tcp"] },
  { id: "naive", label: "NaïveProxy", type: "naive", port: 2096, transports: ["tcp", "udp"] }
] as const satisfies readonly Preset[];

export type SingboxPresetId = (typeof singboxPresets)[number]["id"];

export type PresetOptions = Omit<InboundDefaults, "tag" | "listenPort"> & {
  /** Site REALITY hides behind. */
  readonly realityServerName?: string;
};

export const DEFAULT_REALITY_SERVER_NAME = "www.google.com";

function presetInbound(id: SingboxPresetId, options: PresetOptions): JsonObject {
  const preset = singboxPresets.find((item) => item.id === id);
  if (!preset) throw new Error(`Unknown preset "${id}".`);
  const node = options.target === "pasarguard-node";
  const inbound = createDefaultInbound(preset.type, { ...options, listenPort: preset.port }) as unknown as JsonObject;
  if (id === "vless-reality") {
    const tls = defaultReality(options.realityServerName ?? DEFAULT_REALITY_SERVER_NAME);
    // On a node flow stands on the inbound and applies to all users.
    return node ? { ...inbound, flow: VISION_FLOW, tls } : { ...inbound, users: sectionItems(inbound, "users").map(([, user]) => ({ ...user, flow: VISION_FLOW })), tls };
  }
  if (id === "vless-ws") return { ...inbound, tls: defaultTls(options), transport: { type: "ws", path: "/ws" } };
  return inbound;
}

/** The first of `base`, `base-2`, `base-3` and so on that is free. */
export function freeTag(base: string, taken: Iterable<string>): string {
  const tags = new Set(taken);
  let tag = base;
  for (let number = 2; tags.has(tag); number += 1) tag = `${base}-${number}`;
  return tag;
}

/** The first port from `start` on that no inbound uses. TCP and UDP are apart. */
export function freePort(config: SingboxConfig | JsonObject, start: number, transports: readonly Transport[]): number {
  const used = new Set<unknown>();
  for (const section of ["inbounds", "endpoints", "services"]) {
    for (const [, item] of sectionItems(config as JsonObject, section)) if (listenTransports(item).some((transport) => transports.includes(transport))) used.add(item.listen_port);
  }
  for (let port = start; port <= 65535; port += 1) if (!used.has(port)) return port;
  throw new Error(`There is no free port from ${start} on.`);
}

export type AddInboundOptions = PresetOptions & {
  /** Tags that other cores use. Hosts name inbounds by tag, so tags must differ between cores. */
  readonly takenTags?: Iterable<string>;
};

export function createPresetInbound(id: SingboxPresetId, options: PresetOptions & { readonly tag?: string; readonly listenPort?: number } = {}): SingboxInbound {
  const inbound = presetInbound(id, options);
  return { ...inbound, tag: options.tag ?? `singbox-${id}`, ...(options.listenPort ? { listen_port: options.listenPort } : {}) } as unknown as SingboxInbound;
}

/** The config with a new inbound at its end, under a tag and a port that nothing else uses. */
export function addInbound(config: SingboxConfig, id: SingboxPresetId, options: AddInboundOptions = {}): SingboxConfig {
  const preset = singboxPresets.find((item) => item.id === id);
  if (!preset) throw new Error(`Unknown preset "${id}".`);
  const object = config as unknown as JsonObject;
  const tags = ["inbounds", "endpoints"].flatMap((section) => sectionItems(object, section).map(([, item]) => asString(item.tag)));
  const inbound = createPresetInbound(id, {
    ...options,
    tag: freeTag(`singbox-${id}`, [...tags, ...(options.takenTags ?? [])]),
    listenPort: freePort(config, preset.port, preset.transports)
  });
  return { ...config, inbounds: [...(config.inbounds ?? []), inbound] };
}

/** A whole config with one inbound, ready to be saved as a core. */
export function createDefaultSingboxConfig(options: AddInboundOptions & { readonly preset?: SingboxPresetId } = {}): SingboxConfig {
  const { preset = "vless-reality", ...rest } = options;
  return addInbound(createBaseConfig(), preset, { target: "pasarguard-node" satisfies SingboxTarget, ...rest });
}
