import { expect, test } from "bun:test";
import { addInbound, createDefaultSingboxConfig, generateClientConfig, getInboundFormMetadata, getLiveApplyImpact, getUserLogin, importSingboxConfig, inboundToOutbound, outboundToUri, validateSingboxConfig, type SingboxInbound } from "../src/index.js";

test("the examples of the README work", () => {
  const first = createDefaultSingboxConfig({ preset: "vless-reality" });
  const config = addInbound(first, "hysteria2", { target: "pasarguard-node" });
  expect(validateSingboxConfig(config, { target: "pasarguard-node" })).toEqual([]);
  expect(importSingboxConfig(`// a core\n${JSON.stringify(config)}`, { target: "pasarguard-node" })).toMatchObject({ ok: true, config, changes: [] });
  expect(getLiveApplyImpact(first, config)).toMatchObject({ mode: "live", disconnects: [] });

  const inbound = config.inbounds?.[0] as SingboxInbound;
  const login = getUserLogin(inbound, { vless: { id: "b831381d-6324-4d53-ad4f-8cda48b30811" } });
  const outbound = login && inboundToOutbound(inbound, login, { address: "vpn.example.com", tag: "My server" });
  if (!outbound?.ok) throw new Error("no outbound");
  const uri = outboundToUri(outbound.value);
  expect(uri.ok && uri.value).toStartWith("vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?");
  expect(validateSingboxConfig(generateClientConfig([outbound.value]))).toEqual([]);
  expect(getInboundFormMetadata("vless", { target: "pasarguard-node" }).groups.map((group) => group.label)).toEqual(["General", "Protocol", "Transport", "TLS", "Multiplex", "Listen options"]);
});
