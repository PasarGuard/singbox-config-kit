import { describe, expect, test } from "bun:test";
import type { JsonObject } from "../src/core/types.js";
import {
  createDefaultDnsServer,
  createDefaultEndpoint,
  createDefaultInbound,
  createDefaultOutbound,
  createDefaultRouteRule,
  generatePassword,
  generateRealityKeyPair,
  generateRealityShortId,
  generateShadowsocksPassword,
  generateUuid,
  generateWireguardKeyPair,
  getRealityPublicKey,
  getWireguardPublicKey
} from "../src/generators/index.js";
import { addInbound, createDefaultSingboxConfig, createPresetInbound, singboxPresets } from "../src/presets/index.js";
import { validateSingboxConfig } from "../src/validate/index.js";
import { REALITY_PRIVATE_KEY, REALITY_PUBLIC_KEY } from "./fixtures/cases.js";
import { endpointTypes, inboundTypes, outboundTypes, typesOf } from "./helpers/types.js";

const errors = (config: unknown, target?: "pasarguard-node") => validateSingboxConfig(config as JsonObject, target ? { target } : {}).filter((issue) => issue.severity === "error");

describe("keys", () => {
  test("have the form sing-box needs", () => {
    const reality = generateRealityKeyPair();
    expect(reality.privateKey).toMatch(/^[\w-]{43}$/);
    expect(getRealityPublicKey(reality.privateKey)).toBe(reality.publicKey);
    expect(getRealityPublicKey(REALITY_PRIVATE_KEY)).toBe(REALITY_PUBLIC_KEY);
    expect(getRealityPublicKey("x")).toBeUndefined();
    const wireguard = generateWireguardKeyPair();
    expect(getWireguardPublicKey(wireguard.privateKey)).toBe(wireguard.publicKey);
    expect(generateRealityShortId()).toMatch(/^[0-9a-f]{16}$/);
    expect(generateRealityShortId(2)).toMatch(/^[0-9a-f]{4}$/);
    expect(generateUuid()).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(generatePassword()).toMatch(/^[\w-]{22}$/);
    expect(atob(generateShadowsocksPassword("2022-blake3-aes-128-gcm"))).toHaveLength(16);
    expect(atob(generateShadowsocksPassword("2022-blake3-aes-256-gcm"))).toHaveLength(32);
    expect(generateUuid()).not.toBe(generateUuid());
  });
});

describe("defaults", () => {
  test("exist for every type and have no errors", () => {
    expect(inboundTypes.length).toBe(19);
    for (const type of inboundTypes.filter((item) => item !== "cloudflared")) expect([type, errors({ inbounds: [createDefaultInbound(type)] })]).toEqual([type, []]);
    // Only the owner of a tunnel has its token.
    expect(errors({ inbounds: [createDefaultInbound("cloudflared")] }).map((issue) => issue.code)).toEqual(["SBK_CLOUDFLARED_TOKEN"]);
    for (const type of outboundTypes) expect([type, errors({ outbounds: [createDefaultOutbound("direct"), { ...createDefaultOutbound(type), tag: "x" }] })]).toEqual([type, []]);
    for (const type of endpointTypes) expect([type, errors({ endpoints: [createDefaultEndpoint(type)] })]).toEqual([type, []]);
    for (const type of typesOf("DNSServer")) {
      const server = createDefaultDnsServer(type as "udp");
      expect([type, errors({ dns: { servers: [{ type: "local", tag: "first" }, { ...server, tag: "x" }] }, outbounds: [createDefaultOutbound("direct")], route: { default_domain_resolver: "first" } })]).toEqual([type, []]);
    }
    for (const action of ["route", "reject", "hijack-dns", "sniff", "resolve"] as const) expect(errors({ outbounds: [createDefaultOutbound("direct")], route: { rules: [createDefaultRouteRule(action)] } })).toEqual([]);
  });

  test("leave the users of a node to the panel", () => {
    expect(createDefaultInbound("trojan", { target: "pasarguard-node" }).users).toBeUndefined();
    expect(createDefaultInbound("trojan").users).toHaveLength(1);
    expect(createDefaultInbound("mixed", { target: "pasarguard-node" }).users).toHaveLength(1);
  });
});

describe("presets", () => {
  test("all fit into one config, for a node and for plain sing-box", () => {
    for (const target of ["pasarguard-node", "sing-box"] as const) {
      let config = createDefaultSingboxConfig({ target });
      for (const { id } of singboxPresets) config = addInbound(config, id, { target });
      expect(config.inbounds).toHaveLength(10);
      expect(new Set(config.inbounds?.map((inbound) => inbound.tag)).size).toBe(10);
      expect(validateSingboxConfig(config, { target }).filter((issue) => issue.severity === "error")).toEqual([]);
    }
  });

  test("keep TCP and UDP ports apart and skip used tags", () => {
    let config = createDefaultSingboxConfig({ takenTags: ["singbox-vless-reality"] });
    config = addInbound(config, "hysteria2");
    config = addInbound(config, "vless-reality");
    expect(config.inbounds?.map((inbound) => [inbound.tag, (inbound as JsonObject).listen_port])).toEqual([
      ["singbox-vless-reality-2", 443],
      ["singbox-hysteria2", 443],
      ["singbox-vless-reality", 444]
    ]);
  });

  test("have no warnings on a node", () => {
    for (const { id } of singboxPresets) {
      expect([id, validateSingboxConfig({ inbounds: [createPresetInbound(id, { target: "pasarguard-node" })], outbounds: [{ type: "direct" }] }, { target: "pasarguard-node" })]).toEqual([id, []]);
    }
  });
});
