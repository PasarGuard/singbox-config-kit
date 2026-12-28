import type { DNSServer, Endpoint, Rule, SingboxConfig } from "../core/generated-types.js";
import type { InboundOf, JsonObject, OutboundOf, SingboxEndpointType, SingboxInboundType, SingboxOutboundType, SingboxTarget } from "../core/types.js";
import { isManagedInboundType } from "../pasarguard/users.js";
import { generatePassword, generateRealityKeyPair, generateRealityShortId, generateShadowsocksPassword, generateUuid, generateWireguardKeyPair } from "./keys.js";

/** The certificate every node-pro has. It is self-signed. */
export const NODE_CERTIFICATE = { certificate_path: "/var/lib/pg-node/certs/ssl_cert.pem", key_path: "/var/lib/pg-node/certs/ssl_key.pem" } as const;

export const DEFAULT_SERVER_NAME = "example.com";

export type InboundDefaults = {
  /** On a node the panel adds the users, so the inbound has none. */
  readonly target?: SingboxTarget;
  readonly tag?: string;
  readonly listen?: string;
  readonly listenPort?: number;
  readonly serverName?: string;
  readonly certificatePath?: string;
  readonly keyPath?: string;
};

const DEFAULT_PORTS: Partial<Record<SingboxInboundType, number>> = { socks: 1080, http: 8080, mixed: 2080, shadowsocks: 8388, redirect: 12345, tproxy: 12346, direct: 5353 };

/** Certificate files from the options, or those of a node. */
export function defaultTls(options: InboundDefaults = {}): JsonObject {
  return {
    enabled: true,
    server_name: options.serverName ?? DEFAULT_SERVER_NAME,
    certificate_path: options.certificatePath ?? NODE_CERTIFICATE.certificate_path,
    key_path: options.keyPath ?? NODE_CERTIFICATE.key_path
  };
}

export function defaultReality(serverName: string): JsonObject {
  return {
    enabled: true,
    server_name: serverName,
    reality: {
      enabled: true,
      handshake: { server: serverName, server_port: 443 },
      private_key: generateRealityKeyPair().privateKey,
      short_id: [generateRealityShortId()]
    }
  };
}

function inboundOptions(type: SingboxInboundType, options: InboundDefaults, withUsers: boolean): JsonObject {
  const tls = defaultTls(options);
  const users = (user: () => JsonObject): JsonObject => (withUsers ? { users: [{ name: "user", ...user() }] } : {});
  switch (type) {
    case "vless":
      return { ...users(() => ({ uuid: generateUuid() })), tls };
    case "vmess":
      return { ...users(() => ({ uuid: generateUuid(), alterId: 0 })) };
    case "trojan":
      return { ...users(() => ({ password: generatePassword() })), tls };
    case "anytls":
      return { ...users(() => ({ password: generatePassword() })), tls };
    case "hysteria2":
      return { ...users(() => ({ password: generatePassword() })), tls: { ...tls, alpn: ["h3"] } };
    case "tuic":
      return { ...users(() => ({ uuid: generateUuid(), password: generatePassword() })), congestion_control: "bbr", tls: { ...tls, alpn: ["h3"] } };
    case "hysteria":
      return { ...users(() => ({ auth_str: generatePassword() })), up_mbps: 100, down_mbps: 100, tls: { ...tls, alpn: ["h3"] } };
    case "naive":
      return { ...(withUsers ? { users: [{ username: "user", password: generatePassword() }] } : {}), tls };
    case "shadowsocks": {
      const method = "2022-blake3-aes-128-gcm";
      return { method, password: generateShadowsocksPassword(method) };
    }
    case "shadowtls":
      return { version: 3, users: [{ name: "user", password: generatePassword() }], handshake: { server: "www.google.com", server_port: 443 }, strict_mode: true };
    case "snell":
      return { version: 5, psk: generatePassword() };
    case "socks":
    case "http":
    case "mixed":
      return { users: [{ username: "user", password: generatePassword() }] };
    case "tun":
      return { address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], auto_route: true, strict_route: true };
    case "cloudflared":
      return { token: "" };
    case "direct":
    case "redirect":
    case "tproxy":
      return {};
  }
}

const WITHOUT_LISTENER: ReadonlySet<SingboxInboundType> = new Set(["tun", "cloudflared"]);

/** Local proxies are for programs on the same machine. Without this, everyone could use them. */
const LOCAL: ReadonlySet<SingboxInboundType> = new Set(["socks", "http", "mixed", "direct"]);

/** An inbound that works as it is: with fresh keys and passwords, and one user unless a panel adds them. */
export function createDefaultInbound<T extends SingboxInboundType>(type: T, options: InboundDefaults = {}): InboundOf<T> {
  const withUsers = options.target !== "pasarguard-node" || !isManagedInboundType(type);
  const listener = WITHOUT_LISTENER.has(type) ? {} : { listen: options.listen ?? (LOCAL.has(type) ? "127.0.0.1" : "::"), listen_port: options.listenPort ?? DEFAULT_PORTS[type] ?? 443 };
  return { type, tag: options.tag ?? `${type}-in`, ...listener, ...inboundOptions(type, options, withUsers) } as unknown as InboundOf<T>;
}

export type OutboundDefaults = { readonly tag?: string; readonly server?: string; readonly serverPort?: number; readonly serverName?: string; readonly members?: readonly string[] };

const FINGERPRINT = { enabled: true, fingerprint: "chrome" };

function outboundOptions(type: SingboxOutboundType, options: OutboundDefaults): JsonObject {
  const server = { server: options.server ?? DEFAULT_SERVER_NAME, server_port: options.serverPort ?? DEFAULT_OUTBOUND_PORTS[type] ?? 443 };
  const tls = { enabled: true, server_name: options.serverName ?? options.server ?? DEFAULT_SERVER_NAME };
  switch (type) {
    case "direct":
    case "block":
    case "tor":
      return {};
    case "selector":
      return { outbounds: options.members ?? ["direct"] };
    case "urltest":
      return { outbounds: options.members ?? ["direct"], interval: "3m" };
    case "socks":
      return { ...server, version: "5" };
    case "http":
      return server;
    case "ssh":
      return { ...server, user: "root", password: "" };
    case "vless":
      return { ...server, uuid: generateUuid(), tls: { ...tls, utls: FINGERPRINT } };
    case "vmess":
      return { ...server, uuid: generateUuid(), security: "auto" };
    case "trojan":
      return { ...server, password: generatePassword(), tls: { ...tls, utls: FINGERPRINT } };
    case "anytls":
      return { ...server, password: generatePassword(), tls: { ...tls, utls: FINGERPRINT } };
    case "shadowsocks": {
      const method = "2022-blake3-aes-128-gcm";
      return { ...server, method, password: generateShadowsocksPassword(method) };
    }
    case "hysteria2":
      return { ...server, password: generatePassword(), tls: { ...tls, alpn: ["h3"] } };
    case "hysteria":
      return { ...server, up_mbps: 100, down_mbps: 100, auth_str: generatePassword(), tls: { ...tls, alpn: ["h3"] } };
    case "tuic":
      return { ...server, uuid: generateUuid(), password: generatePassword(), congestion_control: "bbr", tls: { ...tls, alpn: ["h3"] } };
    case "naive":
      return { ...server, username: "user", password: generatePassword(), tls };
    case "shadowtls":
      return { ...server, version: 3, password: generatePassword(), tls: { ...tls, utls: FINGERPRINT } };
    case "snell":
      // A version 5 server takes version 4 clients, and sing-box has no version 5 client.
      return { ...server, version: 4, psk: generatePassword() };
    case "bridge":
      return { interface: "eth0" };
  }
}

const DEFAULT_OUTBOUND_PORTS: Partial<Record<SingboxOutboundType, number>> = { socks: 1080, http: 8080, ssh: 22, shadowsocks: 8388 };

export function createDefaultOutbound<T extends SingboxOutboundType>(type: T, options: OutboundDefaults = {}): OutboundOf<T> {
  return { type, tag: options.tag ?? (type === "direct" || type === "block" ? type : `${type}-out`), ...outboundOptions(type, options) } as unknown as OutboundOf<T>;
}

export type EndpointDefaults = { readonly tag?: string; readonly server?: string };

export function createDefaultEndpoint(type: SingboxEndpointType, options: EndpointDefaults = {}): Endpoint {
  const tag = options.tag ?? type;
  const server = options.server ?? DEFAULT_SERVER_NAME;
  const values = (): JsonObject => {
    switch (type) {
      case "wireguard":
        return {
          address: ["10.0.0.2/32"],
          private_key: generateWireguardKeyPair().privateKey,
          peers: [{ address: server, port: 51820, public_key: generateWireguardKeyPair().publicKey, allowed_ips: ["0.0.0.0/0", "::/0"] }]
        };
      case "openvpn-client":
        return { server, server_port: 1194, network: "udp", username: "user", password: "", tls: { certificate_path: "ca.pem", remote_certificate_tls: "server" } };
      case "openvpn-server":
        return { listen: "::", listen_port: 1194, network: "udp", address: ["10.8.0.1/24"], users: [{ username: "user", password: generatePassword() }], tls: { ...NODE_CERTIFICATE, verify_client_certificate: "none" } };
      case "openconnect":
        return { server, username: "", password: "" };
      case "tailscale":
        return { state_directory: "tailscale", auth_key: "" };
    }
  };
  return { type, tag, ...values() } as unknown as Endpoint;
}

export type DnsServerType = DNSServer["type"];

export function createDefaultDnsServer(type: Exclude<DnsServerType, undefined>, tag: string = type): DNSServer {
  const values: Partial<Record<string, JsonObject>> = {
    udp: { server: "1.1.1.1" },
    tcp: { server: "1.1.1.1" },
    tls: { server: "1.1.1.1" },
    https: { server: "1.1.1.1" },
    h3: { server: "1.1.1.1" },
    quic: { server: "94.140.14.14" },
    fakeip: { inet4_range: "198.18.0.0/15", inet6_range: "fc00::/18" },
    hosts: { predefined: { localhost: ["127.0.0.1", "::1"] } }
  };
  return { type, tag, ...values[type] } as unknown as DNSServer;
}

/** `route` needs an outbound, the other actions work as they are. */
export function createDefaultRouteRule(action: "route" | "reject" | "hijack-dns" | "sniff" | "resolve" = "route", outbound = "direct"): Rule {
  switch (action) {
    case "route":
      return { domain_suffix: ["example.com"], action: "route", outbound };
    case "reject":
      return { ip_is_private: true, action: "reject" };
    case "hijack-dns":
      return { protocol: "dns", action: "hijack-dns" };
    case "sniff":
      return { action: "sniff" };
    case "resolve":
      return { action: "resolve" };
  }
}

/** Logs warnings, sends everything out directly and keeps clients away from the networks of the server. */
export function createBaseConfig(): SingboxConfig {
  return {
    log: { level: "warn" },
    inbounds: [],
    outbounds: [{ type: "direct", tag: "direct" }],
    route: { rules: [{ action: "sniff" }, { ip_is_private: true, action: "reject" }], final: "direct" }
  };
}
