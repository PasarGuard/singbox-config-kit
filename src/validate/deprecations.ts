import { asList, asObject, asString, asStrings, isJsonObject, joinPointer } from "../core/json.js";
import { parseIp } from "../core/ip.js";
import type { JsonObject, JsonValue } from "../core/types.js";
import { sectionItems } from "../singbox/access.js";
import { singboxManifest } from "../singbox/manifest.js";
import type { SingboxNotice, SingboxRelease } from "../singbox/schema-types.js";
import type { ValidationContext } from "./report.js";

/** How each notice of sing-box shows in a config, and what to use instead. */
const REPLACEMENTS: Readonly<Record<string, string>> = {
  "outbound-dns-rule-item": "Use domain_resolver in the outbound, or route.default_domain_resolver.",
  "missing-domain-resolver": "Set route.default_domain_resolver to the tag of a DNS server.",
  "legacy-domain-strategy-options": "Use domain_resolver with a strategy.",
  "inline-acme-options": "Move them to certificate_providers and name the provider in tls.certificate_provider.",
  "legacy-rule-set-download-detour": "Use http_client with detour.",
  "implicit-default-http-client": "Set route.default_http_client, or http_client in the rule set.",
  "dns-rule-rule-set-ip-cidr-accept-empty": "Use an evaluate rule and match_response.",
  "legacy-dns-address-filter": "Use an evaluate rule and match_response.",
  "legacy-dns-rule-strategy": "Use a rule with query_type and the action predefined or reject.",
  "independent-dns-cache": "Remove it. The cache is always kept apart by DNS server.",
  "store-rdrc": "Use store_dns, or remove it."
};

function minor(version: string): number {
  return Number(version.split(".")[1]);
}

/** sing-box refuses a feature, unless an environment variable allows it, one minor version before its removal. */
export function isRefused(notice: SingboxNotice, release: SingboxRelease): boolean {
  return minor(notice.removal) - minor(release.version) <= 1;
}

function isDomain(server: JsonValue | undefined): boolean {
  const value = asString(server);
  return value !== "" && parseIp(value.replace(/^\[|\]$/g, "")) === undefined;
}

/** Objects that open connections to a domain without saying who resolves it. */
function* unresolvedDials(config: JsonObject): Generator<string> {
  const needs = (item: JsonObject, domain: boolean): boolean => domain && asString(item.detour) === "" && !hasResolver(item);
  for (const [index, item] of sectionItems(config, "outbounds")) {
    const type = asString(item.type);
    if (needs(item, type === "direct" || isDomain(item.server))) yield joinPointer("/outbounds", index);
  }
  for (const [index, item] of sectionItems(config, "endpoints")) {
    if (item.type === "wireguard" && !hasResolver(item) && sectionItems(item, "peers").some(([, peer]) => isDomain(peer.address))) yield joinPointer("/endpoints", index);
  }
  for (const [index, item] of sectionItems(config, "inbounds")) {
    const reality = asObject(asObject(item.tls).reality);
    const handshakes: (readonly [string, JsonObject])[] = [];
    if (asObject(item.tls).enabled === true && reality.enabled === true) handshakes.push([joinPointer("/inbounds", index, "tls", "reality", "handshake"), asObject(reality.handshake)]);
    if (item.type === "shadowtls") handshakes.push([joinPointer("/inbounds", index, "handshake"), asObject(item.handshake)]);
    for (const [path, handshake] of handshakes) if (needs(handshake, isDomain(handshake.server))) yield path;
  }
  // Without outbounds sing-box adds a direct one.
  if (sectionItems(config, "outbounds").length + sectionItems(config, "endpoints").length === 0) yield "/route";
  const ntp = asObject(config.ntp);
  if (ntp.enabled === true && needs(ntp, isDomain(ntp.server))) yield "/ntp";
}

export function hasResolver(item: JsonObject): boolean {
  const resolver = item.domain_resolver;
  return isJsonObject(resolver) ? asString(resolver.server) !== "" : asString(resolver) !== "";
}

const DIALER_LISTS = ["outbounds", "endpoints"] as const;

/** Where a config uses something sing-box announced the end of. */
export function findDeprecations(config: JsonObject): { readonly id: string; readonly path: string }[] {
  const found: { id: string; path: string }[] = [];
  const add = (id: string, path: string): void => void found.push({ id, path });
  const dns = asObject(config.dns);
  const route = asObject(config.route);
  const defaultResolver = hasResolver({ domain_resolver: route.default_domain_resolver });

  for (const section of DIALER_LISTS) {
    for (const [index, item] of sectionItems(config, section)) {
      // sing-box only looks at it when it resolves the address of the server.
      const resolver = asObject(item.domain_resolver);
      const resolves = item.type === "direct" || isDomain(item.server) || section === "endpoints";
      if (asString(item.domain_strategy) !== "" && resolves && asString(resolver.strategy) === "") add("legacy-domain-strategy-options", joinPointer("", section, index, "domain_strategy"));
    }
  }
  if (sectionItems(dns, "servers").length > 1 && !defaultResolver) for (const path of unresolvedDials(config)) add("missing-domain-resolver", path);
  for (const [index, item] of sectionItems(config, "inbounds")) {
    const tls = asObject(item.tls);
    if (tls.enabled === true && asStrings(asObject(tls.acme).domain).length > 0) add("inline-acme-options", joinPointer("/inbounds", index, "tls", "acme"));
  }

  const rules = sectionItems(dns, "rules");
  const usesResponses = rules.some(([, rule]) => rule.action === "evaluate" || rule.action === "respond" || (rule.match_response !== undefined && rule.match_response !== null && rule.match_response !== false));
  for (const [index, rule] of rules) {
    const at = (name: string) => joinPointer("/dns/rules", index, name);
    if (asList(rule.outbound).length > 0) add("outbound-dns-rule-item", at("outbound"));
    if (rule.rule_set_ip_cidr_accept_empty === true) add("dns-rule-rule-set-ip-cidr-accept-empty", at("rule_set_ip_cidr_accept_empty"));
    if (!usesResponses) {
      for (const name of ["ip_cidr", "ip_is_private", "ip_accept_any"]) {
        if (rule[name] === true || (rule[name] !== false && asList(rule[name]).length > 0)) add("legacy-dns-address-filter", at(name));
      }
    }
    if (asString(rule.strategy) !== "") add("legacy-dns-rule-strategy", at("strategy"));
  }
  if (dns.independent_cache === true) add("independent-dns-cache", "/dns/independent_cache");
  if (asObject(asObject(config.experimental).cache_file).store_rdrc === true) add("store-rdrc", "/experimental/cache_file/store_rdrc");

  for (const [index, set] of sectionItems(route, "rule_set")) {
    if (set.type !== "remote") continue;
    if (asString(set.download_detour) !== "") add("legacy-rule-set-download-detour", joinPointer("/route/rule_set", index, "download_detour"));
    else if ((set.http_client === undefined || set.http_client === null || set.http_client === "") && asString(route.default_http_client) === "" && sectionItems(config, "http_clients").length === 0) {
      add("implicit-default-http-client", joinPointer("/route/rule_set", index));
    }
  }
  return found;
}

export function checkDeprecations({ config, release, report }: ValidationContext): void {
  for (const { id, path } of findDeprecations(config)) {
    const notice = singboxManifest.notices.find((item) => item.id === id);
    if (!notice) continue;
    const refused = isRefused(notice, release);
    const replacement = REPLACEMENTS[id];
    const finding = {
      code: "SBK_DEPRECATED",
      category: "compatibility",
      path,
      message: `Deprecated since sing-box ${notice.deprecated}: ${notice.description}. ${refused ? `sing-box ${release.version} refuses it.` : `sing-box ${notice.removal} will not read it any more.`}`,
      ...(replacement ? { suggestion: replacement } : {}),
      ...(notice.url ? { url: notice.url } : {})
    } as const;
    if (refused) report.error(finding);
    else report.warn(finding);
  }
}

/** Ids of the notices the kit can find in a config. */
export const knownDeprecationIds: readonly string[] = Object.keys(REPLACEMENTS);
