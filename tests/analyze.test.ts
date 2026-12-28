import { describe, expect, test } from "bun:test";
import { analyzeConfig, diffConfigs, explainConfig, getLiveApplyImpact } from "../src/analyze/index.js";
import type { JsonObject } from "../src/core/types.js";
import { addInbound, createDefaultSingboxConfig, singboxPresets } from "../src/presets/index.js";
import { liveCases } from "./fixtures/live.js";

const codes = (config: JsonObject, options = {}) => analyzeConfig(config, options).map((issue) => issue.code).sort();

describe("diffConfigs", () => {
  test("matches entries by tag", () => {
    const [a, b, c] = ["a", "b", "c"].map((tag) => ({ type: "direct", tag })) as unknown as [JsonObject, JsonObject, JsonObject];
    expect(diffConfigs({ outbounds: [a, b] }, { outbounds: [c, a, { ...b, detour: "a" }] })).toEqual([
      { op: "added", path: "/outbounds/0", after: c },
      { op: "added", path: "/outbounds/2/detour", after: "a" }
    ]);
    expect(diffConfigs({ outbounds: [a, b] }, { outbounds: [b] })).toEqual([{ op: "removed", path: "/outbounds/0", before: a }]);
    expect(diffConfigs({ outbounds: [a, b] }, { outbounds: [b, a] })).toEqual([{ op: "moved", path: "/outbounds", before: ["a", "b"], after: ["b", "a"] }]);
  });

  test("finds the rule that was put in between", () => {
    const rules = [1, 2, 3, 4].map((port) => ({ port, outbound: "x" }));
    const [first, second, third, fourth] = rules as unknown as [JsonObject, JsonObject, JsonObject, JsonObject];
    expect(diffConfigs({ rules }, { rules: [first, { port: 9 }, second, { ...third, outbound: "y" }, fourth] })).toEqual([
      { op: "added", path: "/rules/1", after: { port: 9 } },
      { op: "changed", path: "/rules/3/outbound", before: "x", after: "y" }
    ]);
    expect(diffConfigs({ rules }, { rules: [first, fourth] })).toHaveLength(2);
    expect(diffConfigs({ a: 1 }, { a: 1 })).toEqual([]);
    expect(diffConfigs({ a: 1 }, [])).toEqual([{ op: "changed", path: "/", before: { a: 1 }, after: [] }]);
  });

  test("stays fast with long lists", () => {
    const domains = Array.from({ length: 20_000 }, (_, index) => `${index}.example.com`);
    const started = performance.now();
    expect(diffConfigs({ domains }, { domains: ["new", ...domains.slice(5)] }).length).toBeGreaterThan(0);
    expect(performance.now() - started).toBeLessThan(1000);
  });
});

describe("getLiveApplyImpact", () => {
  for (const { name, before, after, excluded, mode, disconnects } of liveCases()) {
    test(name, () => {
      const impact = getLiveApplyImpact(before, after, excluded ? { excludedInbounds: excluded } : {});
      expect([impact.mode, impact.mode === "restart" ? undefined : impact.disconnects]).toEqual([mode, disconnects]);
      expect(impact.reasons.length > 0).toBe(mode === "restart");
    });
  }
});

describe("analyzeConfig", () => {
  test("has nothing to say about the presets on a node", () => {
    let config = createDefaultSingboxConfig();
    for (const { id } of singboxPresets) config = addInbound(config, id, { target: "pasarguard-node" });
    // Only the VLESS inbound over WebSocket has no flow, and there it cannot have one.
    expect(analyzeConfig(config, { target: "pasarguard-node" })).toEqual([]);
  });

  test("finds what is open to everyone", () => {
    expect(codes({ inbounds: [{ type: "mixed", listen: "::", listen_port: 1080 }], outbounds: [{ type: "direct" }], experimental: { clash_api: { external_controller: ":9090" } }, log: { level: "debug" } })).toEqual(["SBK_LOG_LEVEL", "SBK_SECURITY_OPEN_API", "SBK_SECURITY_OPEN_PROXY", "SBK_SECURITY_PRIVATE_NETWORK"]);
    expect(codes({ inbounds: [{ type: "mixed", listen: "127.0.0.1", listen_port: 1080 }], outbounds: [{ type: "direct" }] })).toEqual([]);
  });

  test("a rule that sends private addresses to a block outbound closes the private network", () => {
    const config = (outbound: string) => ({ inbounds: [{ type: "vless", tag: "in", listen: "::", listen_port: 443 }], outbounds: [{ type: "direct", tag: "direct" }, { type: "block", tag: "block" }], route: { rules: [{ ip_is_private: true, outbound }] } });
    expect(codes(config("block"))).not.toContain("SBK_SECURITY_PRIVATE_NETWORK");
    expect(codes(config("direct"))).toContain("SBK_SECURITY_PRIVATE_NETWORK");
  });

  test("finds rules that see nothing", () => {
    const rule = { domain_suffix: [".example"], action: "reject" };
    const config = (rules: JsonObject[]) => ({ inbounds: [{ type: "mixed", listen: "127.0.0.1", listen_port: 1080 }], outbounds: [{ type: "direct" }], route: { rules } });
    expect(codes(config([rule]))).toEqual(["SBK_ROUTE_SNIFF"]);
    expect(codes(config([rule, { action: "sniff" }]))).toEqual(["SBK_ROUTE_SNIFF"]);
    expect(codes(config([{ action: "sniff" }, rule]))).toEqual([]);
  });
});

test("explainConfig says it in words", () => {
  const entries = explainConfig(createDefaultSingboxConfig());
  expect(entries.map(({ path, title, detail }) => `${path} | ${title} | ${detail}`)).toEqual([
    '/inbounds/0 | VLESS inbound "singbox-vless-reality" | Listens on :: port 443 (TCP), REALITY as www.google.com.',
    "/route/rules/0 | Route rule 1 | All traffic is looked into, to find its protocol and domain.",
    "/route/rules/1 | Route rule 2 | Traffic with ip is private is refused.",
    "/route/final | Everything else | Goes to direct.",
    '/outbounds/0 | Direct outbound "direct" | Connects to the destination by itself.'
  ]);
});
