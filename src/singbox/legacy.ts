import type { Issue } from "../core/types.js";

const DOCS = "https://sing-box.sagernet.org";

type Legacy = { readonly path: RegExp; readonly names: readonly string[]; readonly removed: string; readonly suggestion: string; readonly url: string };

/** Fields and types that older versions had. The schema only knows that they are not there. */
const REMOVED_FIELDS: readonly Legacy[] = [
  { path: /^\/inbounds\/\d+$/, names: ["sniff", "sniff_override_destination", "sniff_timeout"], removed: "1.13.0", suggestion: 'Use a route rule with the action "sniff".', url: `${DOCS}/migration/#migrate-legacy-inbound-fields-to-rule-actions` },
  { path: /^\/inbounds\/\d+$/, names: ["domain_strategy"], removed: "1.13.0", suggestion: 'Use a route rule with the action "resolve".', url: `${DOCS}/migration/#migrate-legacy-inbound-fields-to-rule-actions` },
  { path: /^\/inbounds\/\d+$/, names: ["udp_disable_domain_unmapping"], removed: "1.13.0", suggestion: 'Use a route rule with the action "route-options".', url: `${DOCS}/migration/#migrate-legacy-inbound-fields-to-rule-actions` },
  { path: /^\/inbounds\/\d+$/, names: ["inet4_address", "inet6_address"], removed: "1.12.0", suggestion: "Use address.", url: `${DOCS}/migration/#tun-address-fields-are-merged` },
  { path: /^\/inbounds\/\d+$/, names: ["inet4_route_address", "inet6_route_address"], removed: "1.12.0", suggestion: "Use route_address.", url: `${DOCS}/migration/#tun-address-fields-are-merged` },
  { path: /^\/inbounds\/\d+$/, names: ["inet4_route_exclude_address", "inet6_route_exclude_address"], removed: "1.12.0", suggestion: "Use route_exclude_address.", url: `${DOCS}/migration/#tun-address-fields-are-merged` },
  { path: /^\/inbounds\/\d+$/, names: ["gso"], removed: "1.12.0", suggestion: "Remove it. It is always on.", url: `${DOCS}/configuration/inbound/tun/` },
  { path: /^\/outbounds\/\d+$/, names: ["override_address", "override_port"], removed: "1.13.0", suggestion: "Set them in the route rule that uses the outbound.", url: `${DOCS}/migration/#migrate-destination-override-fields-to-route-options` },
  { path: /^\/route$/, names: ["geoip", "geosite"], removed: "1.12.0", suggestion: "Use rule_set.", url: `${DOCS}/migration/#migrate-geoip-to-rule-sets` },
  { path: /^\/(route|dns)\/rules\/.*$/, names: ["geoip", "geosite", "source_geoip"], removed: "1.12.0", suggestion: "Use rule_set.", url: `${DOCS}/migration/#migrate-geosite-to-rule-sets` },
  { path: /^\/dns\/servers\/\d+$/, names: ["address", "address_resolver", "address_strategy", "address_fallback_delay", "strategy", "client_subnet"], removed: "1.14.0", suggestion: "Use a server with a type, such as udp, tls or https.", url: `${DOCS}/migration/#migrate-to-new-dns-server-formats` },
  { path: /^\/dns$/, names: ["fakeip"], removed: "1.14.0", suggestion: "Use a server of the type fakeip.", url: `${DOCS}/migration/#migrate-to-new-dns-server-formats` },
  { path: /^\/experimental\/clash_api$/, names: ["store_mode", "store_selected", "store_fakeip", "cache_file", "cache_id"], removed: "1.10.0", suggestion: "Use experimental.cache_file.", url: `${DOCS}/configuration/experimental/cache-file/` }
];

const REMOVED_TYPES: readonly (Omit<Legacy, "names"> & { readonly types: readonly string[] })[] = [
  { path: /^\/outbounds\/\d+$/, types: ["dns"], removed: "1.13.0", suggestion: 'Use a route rule with the action "hijack-dns".', url: `${DOCS}/migration/#migrate-legacy-special-outbounds-to-rule-actions` },
  { path: /^\/outbounds\/\d+$/, types: ["wireguard"], removed: "1.13.0", suggestion: "Use an endpoint of the type wireguard.", url: `${DOCS}/migration/#migrate-wireguard-outbound-to-endpoint` },
  { path: /^\/(in|out)bounds\/\d+$/, types: ["shadowsocksr"], removed: "1.6.0", suggestion: "Use another protocol.", url: `${DOCS}/deprecated/` }
];

/** Fields that sing-box still reads but left out of its schema. */
const HIDDEN_FIELDS: readonly { readonly path: RegExp; readonly names: readonly string[]; readonly suggestion: string }[] = [
  { path: /^\/(outbounds|endpoints|dns\/servers|http_clients)\/\d+$|^\/ntp$|\/handshake$|\/http_client$/, names: ["domain_strategy"], suggestion: "Use domain_resolver with a strategy." },
  { path: /^\/dns$/, names: ["independent_cache"], suggestion: "Remove it. The cache is always kept apart by DNS server." },
  { path: /^\/experimental\/cache_file$/, names: ["store_rdrc"], suggestion: "Use store_dns, or remove it." },
  { path: /^\/dns\/rules\/.*$/, names: ["outbound"], suggestion: "Use domain_resolver in the outbound, or route.default_domain_resolver." },
  { path: /^\/dns\/rules\/\d+$/, names: ["strategy"], suggestion: "Use a rule with query_type and the action predefined or reject." },
  { path: /^\/dns\/rules\/.*$/, names: ["rule_set_ip_cidr_accept_empty"], suggestion: "Use an evaluate rule and match_response." },
  { path: /\/tls$/, names: ["acme"], suggestion: "Move it to certificate_providers and name the provider in tls.certificate_provider." },
  { path: /^\/route\/rule_set\/\d+$/, names: ["download_detour"], suggestion: "Use http_client with detour." },
  { path: /^\/(in|out)bounds\/\d+$/, names: ["recv_window_conn", "recv_window_client", "recv_window", "max_conn_client", "disable_mtu_discovery"], suggestion: "Use the QUIC fields, such as connection_receive_window, stream_receive_window and disable_path_mtu_discovery." }
];

/**
 * Says what became of a field or type that older versions had. sing-box ignores a removed field that is false or empty,
 * so `unused` makes it a warning.
 */
export function explainLegacy(issue: Issue, unused: boolean): Issue {
  const slash = issue.path.lastIndexOf("/");
  const parent = issue.path.slice(0, slash) || "/";
  const name = issue.path.slice(slash + 1);
  if (issue.code === "SBK_SCHEMA_UNKNOWN_FIELD") {
    const legacy = REMOVED_FIELDS.find((entry) => entry.path.test(parent) && entry.names.includes(name));
    if (legacy) return { ...issue, code: "SBK_REMOVED_FIELD", severity: unused ? "warning" : "error", category: "compatibility", message: `sing-box ${legacy.removed} removed the field "${name}".`, suggestion: legacy.suggestion, url: legacy.url };
    const hidden = HIDDEN_FIELDS.find((entry) => entry.path.test(parent) && entry.names.includes(name));
    if (hidden) return { ...issue, code: "SBK_DEPRECATED", severity: "warning", category: "compatibility", message: `sing-box still reads "${name}", but it is deprecated.`, suggestion: hidden.suggestion };
  }
  if (issue.code === "SBK_SCHEMA_UNKNOWN_TYPE" && name === "type") {
    const legacy = REMOVED_TYPES.find((entry) => entry.path.test(parent) && entry.types.some((type) => issue.message.startsWith(`Unknown type "${type}"`)));
    if (legacy) return { ...issue, code: "SBK_REMOVED_TYPE", category: "compatibility", message: `sing-box ${legacy.removed} removed this type.`, suggestion: legacy.suggestion, url: legacy.url };
  }
  return issue;
}
