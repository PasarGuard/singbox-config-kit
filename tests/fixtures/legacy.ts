import type { JsonObject } from "../../src/core/types.js";
import { UUID } from "./cases.js";
import { getWireguardPublicKey } from "../../src/generators/index.js";

const PRIVATE = "YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=";
const PUBLIC = getWireguardPublicKey(PRIVATE) as string;

/** Configs of sing-box 1.8 to 1.13, and what they are in 1.14. */
export function legacyCases(): (readonly [string, JsonObject, JsonObject?])[] {
  return [
    [
      "inbound fields become rules, in the old order",
      {
        inbounds: [
          { type: "mixed", tag: "a", listen: "127.0.0.1", listen_port: 21001, sniff: true, sniff_timeout: "1s", domain_strategy: "prefer_ipv4" },
          { type: "mixed", tag: "b", listen: "127.0.0.1", listen_port: 21002, sniff: true, sniff_timeout: "1s", udp_disable_domain_unmapping: true },
          { type: "socks", listen: "127.0.0.1", listen_port: 21003, sniff: true, sniff_override_destination: false },
          { type: "socks", tag: "c", listen: "127.0.0.1", listen_port: 21004, sniff: false }
        ],
        outbounds: [{ type: "direct", tag: "direct" }],
        route: { rules: [{ domain: ["example.com"], outbound: "direct" }] }
      },
      {
        inbounds: [
          { type: "mixed", tag: "a", listen: "127.0.0.1", listen_port: 21001 },
          { type: "mixed", tag: "b", listen: "127.0.0.1", listen_port: 21002 },
          { type: "socks", listen: "127.0.0.1", listen_port: 21003, tag: "socks-in" },
          { type: "socks", tag: "c", listen: "127.0.0.1", listen_port: 21004 }
        ],
        outbounds: [{ type: "direct", tag: "direct" }],
        route: {
          rules: [
            { inbound: ["a", "b"], action: "sniff", timeout: "1s" },
            { inbound: ["socks-in"], action: "sniff" },
            { inbound: ["a"], action: "resolve", strategy: "prefer_ipv4" },
            { inbound: ["b"], action: "route-options", udp_disable_domain_unmapping: true },
            { domain: ["example.com"], outbound: "direct" }
          ]
        }
      }
    ],
    [
      "TUN addresses",
      { inbounds: [{ type: "tun", tag: "tun", inet4_address: "172.19.0.1/30", inet6_address: ["fdfe:dcba:9876::1/126"], inet4_route_address: ["0.0.0.0/1"], inet6_route_exclude_address: "fc00::/7", gso: true }] },
      { inbounds: [{ type: "tun", tag: "tun", address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], route_address: ["0.0.0.0/1"], route_exclude_address: ["fc00::/7"] }] }
    ],
    [
      "the dns outbound",
      { outbounds: [{ type: "direct", tag: "direct" }, { type: "dns", tag: "dns-out" }], route: { rules: [{ protocol: "dns", outbound: "dns-out" }, { type: "logical", mode: "or", rules: [{ port: 53 }, { protocol: "dns" }], outbound: "dns-out" }] } },
      { outbounds: [{ type: "direct", tag: "direct" }], route: { rules: [{ protocol: "dns", action: "hijack-dns" }, { type: "logical", mode: "or", rules: [{ port: 53 }, { protocol: "dns" }], action: "hijack-dns" }] } }
    ],
    [
      "a WireGuard outbound that was the default",
      { outbounds: [{ type: "wireguard", tag: "wg", server: "192.0.2.1", server_port: 51820, system_interface: false, local_address: ["10.0.0.2/32"], private_key: PRIVATE, peer_public_key: PUBLIC, reserved: [1, 2, 3], mtu: 1408 }, { type: "direct", tag: "direct" }] },
      {
        outbounds: [{ type: "direct", tag: "direct" }],
        endpoints: [{ type: "wireguard", tag: "wg", address: ["10.0.0.2/32"], private_key: PRIVATE, mtu: 1408, peers: [{ address: "192.0.2.1", port: 51820, allowed_ips: ["0.0.0.0/0", "::/0"], public_key: PUBLIC, reserved: [1, 2, 3] }] }],
        route: { final: "wg" }
      }
    ],
    [
      "a WireGuard outbound with a list of peers",
      { outbounds: [{ type: "direct", tag: "direct" }, { type: "wireguard", tag: "wg", local_address: "10.0.0.2/32", private_key: PRIVATE, peers: [{ server: "192.0.2.1", server_port: 1, public_key: PUBLIC, allowed_ips: ["10.0.0.0/8"] }], workers: 2 }], route: { rules: [{ port: 80, outbound: "wg" }] } },
      { outbounds: [{ type: "direct", tag: "direct" }], endpoints: [{ type: "wireguard", tag: "wg", address: "10.0.0.2/32", private_key: PRIVATE, workers: 2, peers: [{ address: "192.0.2.1", port: 1, allowed_ips: ["10.0.0.0/8"], public_key: PUBLIC }] }], route: { rules: [{ port: 80, outbound: "wg" }] } }
    ],
    [
      "the destination override of direct outbounds",
      { outbounds: [{ type: "direct", tag: "a", override_address: "192.0.2.1", override_port: 443 }, { type: "direct", tag: "b", override_port: 80 }], route: { rules: [{ port: 81, outbound: "b" }] } },
      { outbounds: [{ type: "direct", tag: "a" }, { type: "direct", tag: "b" }], route: { rules: [{ port: 81, outbound: "b", override_port: 80 }, { action: "route-options", override_address: "192.0.2.1", override_port: 443 }] } }
    ],
    [
      "GeoIP and Geosite",
      {
        outbounds: [{ type: "direct", tag: "direct" }, { type: "socks", tag: "proxy", server: "192.0.2.1", server_port: 1080 }],
        route: { geoip: { download_detour: "proxy" }, rules: [{ geoip: "private", outbound: "direct" }, { geosite: ["cn", "google@cn"], geoip: "cn", outbound: "direct" }, { source_geoip: ["private", "ir"], port: 80, invert: true, outbound: "proxy" }, { source_geoip: "ir", geosite: "cn", port: 80, invert: true, outbound: "proxy" }] }
      },
      {
        outbounds: [{ type: "direct", tag: "direct" }, { type: "socks", tag: "proxy", server: "192.0.2.1", server_port: 1080 }],
        http_clients: [{ tag: "download-direct" }, { tag: "download-proxy", detour: "proxy" }],
        route: {
          rules: [
            { ip_is_private: true, outbound: "direct" },
            { rule_set: ["geosite-cn", "geosite-google@cn", "geoip-cn"], outbound: "direct" },
            { port: 80, invert: true, outbound: "proxy", source_ip_is_private: true, rule_set: ["geoip-ir"], rule_set_ip_cidr_match_source: true },
            { type: "logical", mode: "and", rules: [{ port: 80, rule_set: ["geosite-cn"] }, { rule_set: ["geoip-ir"], rule_set_ip_cidr_match_source: true }], invert: true, outbound: "proxy" }
          ],
          rule_set: [
            { type: "remote", tag: "geosite-cn", format: "binary", url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs", http_client: "download-direct" },
            { type: "remote", tag: "geosite-google@cn", format: "binary", url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google@cn.srs", http_client: "download-direct" },
            { type: "remote", tag: "geoip-cn", format: "binary", url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs", http_client: "download-proxy" },
            { type: "remote", tag: "geoip-ir", format: "binary", url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs", http_client: "download-proxy" }
          ]
        }
      }
    ],
    [
      "every form of DNS address",
      {
        dns: {
          servers: [
            { tag: "a", address: "1.1.1.1" }, { tag: "b", address: "udp://1.1.1.1:5353" }, { tag: "c", address: "tcp://[2606:4700::1111]:53" }, { tag: "d", address: "tls://dns.google", address_resolver: "a" },
            { tag: "e", address: "https://dns.google/dns-query", address_resolver: "a", address_strategy: "ipv4_only" }, { tag: "f", address: "https://1.1.1.1/other" }, { tag: "g", address: "quic://1.1.1.1" }, { tag: "h", address: "h3://1.1.1.1:8443/dns-query" },
            { tag: "i", address: "local", detour: "direct" }, { tag: "j", address: "dhcp://eth0" }, { tag: "k", address: "dhcp://auto" }, { tag: "l", address: "2606:4700::1111", detour: "direct" }
          ]
        },
        outbounds: [{ type: "direct", tag: "direct" }]
      },
      {
        dns: {
          servers: [
            { type: "udp", tag: "a", server: "1.1.1.1" }, { type: "udp", tag: "b", server: "1.1.1.1", server_port: 5353 }, { type: "tcp", tag: "c", server: "2606:4700::1111" }, { type: "tls", tag: "d", server: "dns.google", domain_resolver: "a" },
            { type: "https", tag: "e", server: "dns.google", domain_resolver: { server: "a", strategy: "ipv4_only" } }, { type: "https", tag: "f", server: "1.1.1.1", path: "/other" }, { type: "quic", tag: "g", server: "1.1.1.1" }, { type: "h3", tag: "h", server: "1.1.1.1", server_port: 8443 },
            { type: "local", tag: "i" }, { type: "dhcp", tag: "j", interface: "eth0" }, { type: "dhcp", tag: "k" }, { type: "udp", tag: "l", server: "2606:4700::1111" }
          ]
        },
        outbounds: [{ type: "direct", tag: "direct" }],
        route: { default_domain_resolver: "a" }
      }
    ],
    [
      "a typical client of 1.11",
      {
        dns: {
          servers: [{ tag: "remote", address: "tls://8.8.8.8", strategy: "ipv4_only" }, { tag: "local", address: "local", detour: "direct" }, { tag: "fake", address: "fakeip" }, { tag: "block", address: "rcode://success" }],
          rules: [{ outbound: "any", server: "local" }, { domain_suffix: ".ads", server: "block", disable_cache: true }, { query_type: ["A", "AAAA"], server: "fake" }],
          fakeip: { enabled: true, inet4_range: "198.18.0.0/15", inet6_range: "fc00::/18" },
          independent_cache: true
        },
        inbounds: [{ type: "mixed", tag: "in", listen: "127.0.0.1", listen_port: 21010, sniff: true }],
        outbounds: [{ type: "vless", tag: "proxy", server: "example.com", server_port: 443, uuid: UUID, domain_strategy: "prefer_ipv4" }, { type: "direct", tag: "direct" }, { type: "dns", tag: "dns-out" }],
        route: { rules: [{ protocol: "dns", outbound: "dns-out" }] },
        experimental: { cache_file: { enabled: true, store_rdrc: true } }
      },
      {
        dns: {
          // Without detour the server used the default outbound.
          servers: [{ type: "tls", tag: "remote", server: "8.8.8.8", detour: "proxy" }, { type: "local", tag: "local" }, { type: "fakeip", tag: "fake", inet4_range: "198.18.0.0/15", inet6_range: "fc00::/18" }],
          rules: [{ domain_suffix: ".ads", action: "predefined", rcode: "NOERROR" }, { query_type: ["A", "AAAA"], server: "fake" }, { query_type: ["AAAA"], action: "predefined" }]
        },
        inbounds: [{ type: "mixed", tag: "in", listen: "127.0.0.1", listen_port: 21010 }],
        outbounds: [{ type: "vless", tag: "proxy", server: "example.com", server_port: 443, uuid: UUID, domain_resolver: { server: "local", strategy: "prefer_ipv4" } }, { type: "direct", tag: "direct" }],
        route: { rules: [{ inbound: ["in"], action: "sniff" }, { protocol: "dns", action: "hijack-dns" }], default_domain_resolver: "local" },
        experimental: { cache_file: { enabled: true, store_dns: true } }
      }
    ],
    [
      "address filters next to query_type",
      {
        dns: {
          servers: [{ type: "local", tag: "l" }, { type: "udp", tag: "u", server: "1.1.1.1" }],
          rules: [{ rule_set: "geoip-cn", inbound: "in", server: "l", rewrite_ttl: 5 }, { ip_is_private: true, ip_cidr: ["10.0.0.0/8"], server: "l" }, { query_type: "HTTPS", action: "reject" }, { domain: "a.com", server: "l", strategy: "ipv6_only" }, { query_type: ["A", "AAAA"], server: "u", strategy: "ipv4_only" }, { query_type: ["A"], port: 53, server: "u", strategy: "ipv4_only" }]
        },
        outbounds: [{ type: "socks", tag: "p", server: "192.0.2.1", server_port: 1 }],
        inbounds: [{ type: "mixed", tag: "in", listen: "127.0.0.1", listen_port: 21030 }],
        route: { rule_set: [{ type: "inline", tag: "geoip-cn", rules: [{ ip_cidr: ["1.0.1.0/24"] }] }] }
      },
      {
        dns: {
          servers: [{ type: "local", tag: "l" }, { type: "udp", tag: "u", server: "1.1.1.1" }],
          rules: [
            { inbound: "in", server: "l", rewrite_ttl: 5, action: "evaluate", tag: "answer-1" },
            { match_response: "answer-1", rule_set: ["geoip-cn"], action: "respond" },
            { server: "l", action: "evaluate", tag: "answer-2" },
            { match_response: "answer-2", ip_cidr: ["10.0.0.0/8"], ip_is_private: true, action: "respond" },
            { query_type: "HTTPS", action: "reject" },
            { domain: "a.com", query_type: ["A"], action: "predefined" },
            { domain: "a.com", server: "l" },
            { query_type: ["AAAA"], action: "predefined" },
            { query_type: ["A", "AAAA"], server: "u" },
            { query_type: ["A"], port: 53, server: "u" }
          ]
        },
        outbounds: [{ type: "socks", tag: "p", server: "192.0.2.1", server_port: 1 }],
        inbounds: [{ type: "mixed", tag: "in", listen: "127.0.0.1", listen_port: 21030 }],
        route: { rule_set: [{ type: "inline", tag: "geoip-cn", rules: [{ ip_cidr: ["1.0.1.0/24"] }] }] }
      }
    ],
    [
      "a refusal as the default DNS server",
      { dns: { servers: [{ tag: "no", address: "rcode://refused" }, { tag: "yes", address: "1.1.1.1", client_subnet: "192.0.2.0/24" }], rules: [{ domain: "example.com", server: "yes" }], final: "no" } },
      { dns: { servers: [{ type: "udp", tag: "yes", server: "1.1.1.1" }], rules: [{ client_subnet: "192.0.2.0/24", domain: "example.com", server: "yes" }, { action: "predefined", rcode: "REFUSED" }] } }
    ],
    [
      "domain_strategy without any DNS server",
      { outbounds: [{ type: "direct", tag: "direct", domain_strategy: "ipv6_only" }, { type: "socks", tag: "ip", server: "192.0.2.1", server_port: 1, domain_strategy: "ipv4_only" }] },
      { outbounds: [{ type: "direct", tag: "direct", domain_resolver: { server: "local", strategy: "ipv6_only" } }, { type: "socks", tag: "ip", server: "192.0.2.1", server_port: 1 }], dns: { servers: [{ type: "local", tag: "local" }] } }
    ],
    [
      "a DNS rule for one outbound",
      { dns: { servers: [{ type: "local", tag: "l" }, { type: "udp", tag: "u", server: "1.1.1.1" }], rules: [{ outbound: ["p"], server: "u", rewrite_ttl: 60 }] }, outbounds: [{ type: "socks", tag: "p", server: "example.com", server_port: 1 }] },
      { dns: { servers: [{ type: "local", tag: "l" }, { type: "udp", tag: "u", server: "1.1.1.1" }] }, outbounds: [{ type: "socks", tag: "p", server: "example.com", server_port: 1, domain_resolver: { server: "u", rewrite_ttl: 60 } }] }
    ],
    [
      "the cache file of the Clash API",
      { experimental: { clash_api: { external_controller: "127.0.0.1:21020", cache_file: "x.db", cache_id: "me", store_selected: true, store_fakeip: true } } },
      { experimental: { clash_api: { external_controller: "127.0.0.1:21020" }, cache_file: { enabled: true, path: "x.db", cache_id: "me", store_fakeip: true } } }
    ],
    [
      "Hysteria windows",
      { outbounds: [{ type: "hysteria", tag: "h", server: "192.0.2.1", server_port: 1, up_mbps: 10, down_mbps: 10, recv_window_conn: 100000, recv_window: 200000, disable_mtu_discovery: true, tls: { enabled: true, server_name: "example.com" } }] },
      { outbounds: [{ type: "hysteria", tag: "h", server: "192.0.2.1", server_port: 1, up_mbps: 10, down_mbps: 10, tls: { enabled: true, server_name: "example.com" }, connection_receive_window: 100000, stream_receive_window: 200000, disable_path_mtu_discovery: true }] }
    ]
  ];
}
