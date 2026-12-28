import type { JsonObject } from "../../src/core/types.js";

type LiveCase = { readonly name: string; readonly before: JsonObject; readonly after: JsonObject; readonly excluded?: readonly string[]; readonly mode: "none" | "live" | "restart"; readonly disconnects?: readonly string[] };

const vless = (tag: string, port: number, more: JsonObject = {}): JsonObject => ({ type: "vless", tag, listen: "127.0.0.1", listen_port: port, ...more });
const direct = { type: "direct", tag: "direct" };

/** Edits of a config, and what node-pro does with them. The Go test of the node runs the same list. */
export function liveCases(): LiveCase[] {
  const base: JsonObject = { log: { level: "warn" }, inbounds: [vless("a", 22001), vless("b", 22002)], outbounds: [direct], route: { rules: [{ port: [25], action: "reject" }], final: "direct" } };
  const route = base.route as JsonObject;
  const inbounds = base.inbounds as JsonObject[];
  return [
    { name: "nothing", before: base, after: { ...base }, mode: "none", disconnects: [] },
    { name: "a new inbound", before: base, after: { ...base, inbounds: [...inbounds, vless("c", 22003)] }, mode: "live", disconnects: [] },
    { name: "one inbound changed", before: base, after: { ...base, inbounds: [vless("a", 22004), vless("b", 22002)] }, mode: "live", disconnects: ["a"] },
    { name: "one inbound removed", before: base, after: { ...base, inbounds: [vless("a", 22001)] }, mode: "live", disconnects: ["b"] },
    { name: "the inbounds in another order", before: base, after: { ...base, inbounds: [...inbounds].reverse() }, mode: "live", disconnects: [] },
    { name: "a new rule", before: base, after: { ...base, route: { ...route, rules: [{ port: [26], action: "reject" }] } }, mode: "live", disconnects: [] },
    { name: "a new outbound", before: base, after: { ...base, outbounds: [direct, { type: "block", tag: "block" }], route: { ...route, final: "block" } }, mode: "live", disconnects: [] },
    { name: "a rule and an inbound", before: base, after: { ...base, inbounds: [vless("a", 22005), vless("b", 22002)], route: { final: "direct" } }, mode: "live", disconnects: ["a"] },
    { name: "the log level", before: base, after: { ...base, log: { level: "info" } }, mode: "restart" },
    { name: "a new DNS server", before: base, after: { ...base, dns: { servers: [{ type: "local", tag: "l" }] } }, mode: "restart" },
    { name: "another option of the route", before: base, after: { ...base, route: { ...route, auto_detect_interface: true } }, mode: "restart" },
    { name: "a rule while there are rule sets", before: { ...base, route: { ...route, rule_set: [{ type: "inline", tag: "s", rules: [{ port: [1] }] }] } }, after: { ...base, route: { final: "direct", rule_set: [{ type: "inline", tag: "s", rules: [{ port: [1] }] }] } }, mode: "restart" },
    { name: "an inbound while there are rule sets", before: { ...base, route: { ...route, rule_set: [{ type: "inline", tag: "s", rules: [{ port: [1] }] }] } }, after: { ...base, inbounds: [vless("a", 22006), vless("b", 22002)], route: { ...route, rule_set: [{ type: "inline", tag: "s", rules: [{ port: [1] }] }] } }, mode: "live", disconnects: ["a"] },
    { name: "an inbound the panel does not manage", before: base, after: { ...base, inbounds: [...inbounds, { type: "mixed", tag: "m", listen: "127.0.0.1", listen_port: 22007 }] }, mode: "restart" },
    { name: "the port of an excluded inbound", before: base, after: { ...base, inbounds: [vless("a", 22001), vless("b", 22008)] }, excluded: ["b"], mode: "restart" },
    { name: "an inbound with the cache file on", before: { ...base, experimental: { cache_file: { enabled: false } } }, after: { ...base, experimental: { cache_file: { enabled: false } }, inbounds: [vless("a", 22009), vless("b", 22002)] }, mode: "restart" },
    { name: "a rule next to an endpoint", before: { ...base, endpoints: [wireguard] }, after: { ...base, endpoints: [wireguard], route: { final: "direct" } }, mode: "restart" }
  ];
}

const wireguard: JsonObject = { type: "wireguard", tag: "wg", address: ["10.7.0.1/24"], private_key: "YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=", listen_port: 22010, peers: [] };
