import type { SingboxConfig } from "../core/generated-types.js";
import { textToBase64 } from "../core/base64.js";
import { makeIssue } from "../core/issues.js";
import { asString } from "../core/json.js";
import { issuesToResult, type Result } from "../core/result.js";
import type { Issue, JsonObject, SingboxOutbound } from "../core/types.js";
import { freeTag } from "../singbox/access.js";
import { outboundToUri } from "./uris.js";

export type ClientConfigOptions = {
  /** `tun` takes all traffic of the device. `mixed` is a local SOCKS and HTTP proxy. */
  readonly mode?: "tun" | "mixed";
  /** The port of the local proxy. */
  readonly port?: number;
  /** The DNS server that is asked through the proxy. */
  readonly dnsServer?: string;
};

const SELECTOR = "proxy";
const URLTEST = "Best Latency";
const PRIVATE_NETWORKS = ["192.168.0.0/16", "10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "fe80::/10", "fc00::/7"];

/**
 * A complete client config around some servers, like the default template of the panel: a selector with all servers and
 * the fastest one, DNS through the proxy, and the addresses of the servers from the DNS of the device.
 */
export function generateClientConfig(outbounds: readonly (SingboxOutbound | JsonObject)[], options: ClientConfigOptions = {}): SingboxConfig {
  const { mode = "tun", port = 2080, dnsServer = "1.1.1.1" } = options;
  const taken = [SELECTOR, URLTEST, "direct"];
  const servers = outbounds.map((outbound) => {
    const tag = freeTag(asString((outbound as JsonObject).tag) || "server", taken);
    taken.push(tag);
    return { ...outbound, tag } as SingboxOutbound;
  });
  const tags = servers.map((server) => asString(server.tag));
  const inbound =
    mode === "tun"
      ? { type: "tun" as const, tag: "tun-in", address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], auto_route: true, strict_route: true, route_exclude_address: PRIVATE_NETWORKS }
      : { type: "mixed" as const, tag: "mixed-in", listen: "127.0.0.1", listen_port: port };
  return {
    log: { level: "warn" },
    dns: {
      servers: [
        { type: "udp", tag: "dns-remote", server: dnsServer, ...(tags.length > 0 ? { detour: SELECTOR } : {}) },
        { type: "local", tag: "dns-local" }
      ],
      final: "dns-remote"
    },
    inbounds: [inbound],
    outbounds: [
      ...(tags.length > 0 ? [{ type: "selector" as const, tag: SELECTOR, outbounds: [...(tags.length > 1 ? [URLTEST] : []), ...tags], interrupt_exist_connections: true }] : []),
      ...(tags.length > 1 ? [{ type: "urltest" as const, tag: URLTEST, outbounds: tags }] : []),
      ...servers,
      { type: "direct", tag: "direct" }
    ],
    route: {
      rules: [{ action: "sniff" }, { protocol: "dns", action: "hijack-dns" }, { ip_is_private: true, outbound: "direct" }],
      final: tags.length > 0 ? SELECTOR : "direct",
      default_domain_resolver: "dns-local",
      ...(mode === "tun" ? { auto_detect_interface: true } : {})
    },
    experimental: { cache_file: { enabled: true, store_dns: true } }
  };
}

export type SubscriptionFormat = "sing-box" | "links" | "links-base64";

/** The text of a subscription. Servers that a format cannot carry are left out, with a warning. */
export function generateSubscription(outbounds: readonly (SingboxOutbound | JsonObject)[], format: SubscriptionFormat, options: ClientConfigOptions = {}): Result<string> {
  if (format === "sing-box") return issuesToResult(JSON.stringify(generateClientConfig(outbounds, options), null, 2), []);
  const issues: Issue[] = [];
  const links = outbounds.flatMap((outbound, index) => {
    const result = outboundToUri(outbound);
    const findings = result.ok ? result.warnings : result.errors;
    issues.push(...findings.map((issue) => makeIssue({ ...issue, severity: "warning", path: `/${index}${issue.path}` })));
    return result.ok ? [result.value] : [];
  });
  const text = links.join("\n");
  return issuesToResult(format === "links" ? text : textToBase64(text), issues);
}
