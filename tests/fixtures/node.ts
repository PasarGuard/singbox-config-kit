import type { JsonObject } from "../../src/core/types.js";

type NodeCase = { readonly name: string; readonly config: JsonObject; readonly excluded?: readonly string[]; /** Codes of the errors. The panel accepts the core when there are none. */ readonly errors: readonly string[] };

const tls = { enabled: true, server_name: "example.com", certificate_path: "/c.pem", key_path: "/k.pem" };
const reality = { enabled: true, server_name: "example.com", reality: { enabled: true, handshake: { server: "example.com", server_port: 443 }, private_key: "UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc", short_id: ["ab"] } };
const one = (type: string, more: JsonObject = {}): JsonObject => ({ inbounds: [{ type, tag: "in", listen: "::", listen_port: 443, ...more }], outbounds: [{ type: "direct", tag: "direct" }] });
const VISION = "xtls-rprx-vision";

/** Cores as the panel gets them. scripts/panel-verdicts.py asks the code of the panel about the same list. */
export const nodeCases: readonly NodeCase[] = [
  { name: "no inbounds", config: { outbounds: [{ type: "direct" }] }, errors: ["SBK_NODE_NO_INBOUNDS"] },
  { name: "no tag", config: one("vless", { tag: "" }), errors: ["SBK_NODE_TAG"] },
  { name: "tag with a comma", config: one("vless", { tag: "a,b", tls }), errors: ["SBK_NODE_TAG"] },
  { name: "tag with an arrow", config: one("vless", { tag: "a<=>b", tls }), errors: ["SBK_NODE_TAG"] },
  { name: "VLESS", config: one("vless", { tls }), errors: [] },
  { name: "VLESS with Vision", config: one("vless", { tls, flow: VISION }), errors: [] },
  { name: "VLESS with an empty flow", config: one("vless", { flow: "" }), errors: [] },
  { name: "Vision without TLS", config: one("vless", { flow: VISION }), errors: ["SBK_NODE_FLOW"] },
  { name: "Vision with a transport", config: one("vless", { tls, flow: VISION, transport: { type: "ws" } }), errors: ["SBK_NODE_FLOW"] },
  { name: "an unknown flow", config: one("vless", { tls, flow: "xtls-rprx-direct" }), errors: ["SBK_NODE_FLOW"] },
  { name: "own users", config: one("trojan", { tls, users: [{ name: "a", password: "b" }] }), errors: ["SBK_NODE_USERS"] },
  { name: "own users on an excluded inbound", config: one("trojan", { tls, users: [{ name: "a", password: "b" }] }), excluded: ["in"], errors: [] },
  { name: "no port", config: { inbounds: [{ type: "vmess", tag: "in" }] }, errors: ["SBK_NODE_PORT"] },
  { name: "AnyTLS without TLS", config: one("anytls"), errors: ["SBK_TLS_REQUIRED"] },
  { name: "naive without TLS", config: one("naive", { network: "tcp" }), errors: ["SBK_TLS_REQUIRED"] },
  { name: "Trojan without TLS", config: one("trojan"), errors: [] },
  { name: "Hysteria2 without TLS", config: one("hysteria2"), errors: ["SBK_TLS_REQUIRED"] },
  { name: "Hysteria2 with REALITY", config: one("hysteria2", { tls: reality }), errors: ["SBK_REALITY_QUIC"] },
  { name: "REALITY without a name", config: one("vless", { tls: { ...reality, server_name: "" } }), errors: ["SBK_NODE_REALITY_NAME"] },
  { name: "REALITY with a bad key", config: one("vless", { tls: { ...reality, reality: { ...reality.reality, private_key: "abc" } } }), errors: ["SBK_REALITY_KEY"] },
  { name: "gRPC", config: one("vmess", { tls, transport: { type: "grpc", service_name: "a" } }), errors: [] },
  { name: "the QUIC transport", config: one("vless", { tls, transport: { type: "quic" } }), errors: ["SBK_NODE_TRANSPORT"] },
  { name: "the QUIC transport on an excluded inbound", config: one("vless", { tls, users: [{ uuid: "b831381d-6324-4d53-ad4f-8cda48b30811" }], transport: { type: "quic" } }), excluded: ["in"], errors: [] },
  { name: "early data in the path", config: one("vless", { tls, transport: { type: "ws", max_early_data: 2048 } }), errors: ["SBK_NODE_EARLY_DATA"] },
  { name: "early data in the header", config: one("vless", { tls, transport: { type: "ws", max_early_data: 2048, early_data_header_name: "Sec-WebSocket-Protocol" } }), errors: [] },
  { name: "Shadowsocks", config: one("shadowsocks", { method: "aes-128-gcm" }), errors: [] },
  { name: "Shadowsocks 2022", config: one("shadowsocks", { method: "2022-blake3-aes-128-gcm", password: "MDEyMzQ1Njc4OWFiY2RlZg==" }), errors: [] },
  { name: "Shadowsocks 2022 with a long key", config: one("shadowsocks", { method: "2022-blake3-aes-128-gcm", password: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" }), errors: ["SBK_SS2022_KEY"] },
  { name: "obfuscation", config: one("hysteria2", { tls, obfs: { type: "salamander", password: "a" } }), errors: [] },
  { name: "new obfuscation", config: one("hysteria2", { tls, obfs: { type: "gecko", password: "a" } }), errors: ["SBK_NODE_OBFS"] },
  { name: "a proxy of its own", config: one("socks", { users: [{ username: "a", password: "b" }] }), errors: [] },
  { name: "WireGuard only", config: { endpoints: [{ type: "wireguard", tag: "wg", address: ["10.0.0.1/24"], private_key: "YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04=", peers: [] }] }, errors: [] }
];
