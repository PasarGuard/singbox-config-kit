import { base64ToBytes } from "../core/base64.js";
import { parseCidr, parseIp } from "../core/ip.js";
import { asList, asObject, asString, joinPointer } from "../core/json.js";
import type { JsonObject, JsonValue } from "../core/types.js";
import { sectionItems } from "../singbox/access.js";
import { hasResolver } from "./deprecations.js";
import { checkDnsMode } from "./dns-mode.js";
import type { Report, ValidationContext } from "./report.js";

/** Whether Go would refuse the pattern, or whether this cannot be told. */
export function checkGoRegex(pattern: string): "ok" | "invalid" | "unknown" {
  if (/\(\?(=|!|<=|<!)/.test(pattern) || /\\[1-9]|\\k</.test(pattern)) return "invalid";
  const translated = pattern
    .replace(/^\(\?[imsU]+\)/, "")
    .replace(/\(\?P</g, "(?<")
    .replace(/\\z/g, "$")
    .replace(/\\A/g, "^");
  try {
    new RegExp(translated);
    return "ok";
  } catch {
    return /\(\?|\\[QEpPC]|\[\[:/.test(translated) ? "unknown" : "invalid";
  }
}

function isPort(text: string): boolean {
  return /^\d+$/.test(text) && Number(text) <= 65535;
}

function isPortRange(text: string): boolean {
  const parts = text.split(":");
  if (parts.length !== 2) return false;
  const [from = "", to = ""] = parts;
  return (from === "" || isPort(from)) && (to === "" || isPort(to));
}

/** Fields that belong to the action of a rule, not to its conditions. */
const NOT_CONDITIONS = new Set([
  "type", "mode", "rules", "invert", "action",
  // route, bypass and route-options
  "outbound", "override_address", "override_port", "network_strategy", "network_type_fallback", "fallback_network_type", "fallback_delay", "udp_disable_domain_unmapping", "udp_connect", "udp_timeout", "tls_fragment", "tls_fragment_fallback_delay", "tls_record_fragment", "tls_spoof", "tls_spoof_method",
  // reject, sniff and resolve
  "method", "no_drop", "sniffer", "timeout", "server", "strategy", "disable_cache", "disable_optimistic_cache", "rewrite_ttl", "client_subnet",
  // DNS
  "tag", "speculative", "race", "remove_client_subnet", "rcode", "answer", "ns", "extra"
]);

const FINAL_ACTIONS = new Set(["", "route", "bypass", "reject", "hijack-dns", "respond", "predefined"]);

/** `network_type` is a condition of a rule but an option of an action, so the caller says which one it is. */
function hasConditions(rule: JsonObject, dns: boolean): boolean {
  if (rule.type === "logical") return sectionItems(rule, "rules").some(([, item]) => hasConditions(item, dns));
  return Object.entries(rule).some(([name, value]) => {
    // In a DNS rule, outbound was a condition.
    if (NOT_CONDITIONS.has(name) && !(dns && name === "outbound")) return false;
    return value !== undefined && value !== null && value !== false && value !== "" && !(Array.isArray(value) && value.length === 0);
  });
}

function checkItems(rule: JsonObject, path: string, report: Report): void {
  const each = (name: string, visit: (value: JsonValue, at: string) => void): void => {
    asList(rule[name]).forEach((value, index) => visit(value, Array.isArray(rule[name]) ? joinPointer(path, name, index) : joinPointer(path, name)));
  };
  for (const name of ["port_range", "source_port_range"]) {
    each(name, (value, at) => {
      if (typeof value === "string" && !isPortRange(value)) report.error({ code: "SBK_PORT_RANGE", path: at, message: `"${value}" is not a port range.`, suggestion: "Write 1000:2000, :3000 or 4000:. Use port for a single one." });
    });
  }
  for (const name of ["domain_regex", "process_path_regex", "package_name_regex"]) {
    each(name, (value, at) => {
      if (typeof value !== "string") return;
      const verdict = checkGoRegex(value);
      if (verdict === "ok") return;
      const finding = { code: "SBK_REGEX", path: at, suggestion: "sing-box uses Go's RE2 syntax, which has no lookahead, lookbehind or backreference." };
      if (verdict === "invalid") report.error({ ...finding, message: `sing-box cannot read the regular expression ${value}` });
      else report.warn({ ...finding, message: `The kit cannot check the regular expression ${value}` });
    });
  }
  for (const name of ["ip_cidr", "source_ip_cidr"]) {
    each(name, (value, at) => {
      if (typeof value === "string" && !parseIp(value) && !parseCidr(value)) report.error({ code: "SBK_RULE_ADDRESS", path: at, message: `"${value}" is not an IP address or a network.`, suggestion: "Write 1.2.3.4, 10.0.0.0/8 or 2001:db8::/32." });
    });
  }
  for (const name of ["domain", "domain_suffix"]) {
    each(name, (value, at) => {
      if (value === "") report.error({ code: "SBK_RULE_EMPTY_ITEM", path: at, message: `${name} must not contain an empty text.` });
    });
  }
}

function walk(rule: JsonObject, path: string, visit: (rule: JsonObject, path: string) => void): void {
  visit(rule, path);
  for (const [index, item] of sectionItems(rule, "rules")) walk(item, joinPointer(path, "rules", index), visit);
}

/** Checks one rule. `nested` rules are parts of a logical rule and have no action. */
function checkRule(rule: JsonObject, path: string, kind: "route" | "dns" | "headless", report: Report): void {
  walk(rule, path, (item, at) => {
    checkItems(item, at, report);
    const isTop = at === path;
    // An empty text in place of a list is a list with an empty text. Only clash_mode is a plain text.
    const used = Object.entries(item).some(([name, value]) => !["type", "invert"].includes(name) && value !== null && value !== undefined && !(Array.isArray(value) && value.length === 0) && !(name === "clash_mode" && value === "") && value !== false);
    const empty = item.type === "logical" ? asList(item.rules).length === 0 : !used;
    const finding = { code: "SBK_RULE_EMPTY", path: at, message: "The rule has no conditions.", suggestion: "Add a condition, such as domain_suffix or ip_cidr." };
    // sing-box lets an empty DNS rule pass and ignores it.
    const ignored = kind === "dns" && isTop && empty && item.type !== "logical" && item.invert !== true && asString(item.type) === "";
    if (ignored) report.warn(finding);
    else if (empty) report.error(finding);
    if (!isTop || kind === "headless" || empty) return;
    const action = asString(item.action);
    if (kind === "route" && ["", "route"].includes(action) && asString(item.outbound) === "") {
      report.error({ code: "SBK_RULE_OUTBOUND", path: joinPointer(at, "outbound"), message: "The rule does not say where the traffic goes.", suggestion: 'Set outbound, or another action such as "reject".' });
    }
    if (kind === "dns" && ["", "route", "evaluate"].includes(action) && asString(item.server) === "") {
      report.error({ code: "SBK_RULE_SERVER", path: joinPointer(at, "server"), message: "The rule does not name a DNS server.", suggestion: "Set server to the tag of a DNS server." });
    }
    if (asString(item.tls_spoof_method) !== "" && asString(item.tls_spoof) === "") {
      report.error({ code: "SBK_RULE_SPOOF", path: joinPointer(at, "tls_spoof_method"), message: "tls_spoof_method needs tls_spoof." });
    }
    for (const name of ["answer", "ns", "extra"]) checkRecords(item, at, name, report);
  });
}

/** DNS records in the form of a zone file. Their full syntax is left to sing-box. */
function checkRecords(rule: JsonObject, path: string, name: string, report: Report): void {
  asList(rule[name]).forEach((value, index) => {
    if (typeof value !== "string" || /^\S+\s+(\d+\s+)?(IN\s+)?(\d+\s+)?[A-Z][A-Z0-9]*\s+\S/i.test(value) || (base64ToBytes(value)?.length ?? 0) > 10) return;
    report.error({ code: "SBK_DNS_RECORD", path: joinPointer(path, name, ...(Array.isArray(rule[name]) ? [index] : [])), message: `"${value}" is not a DNS record.`, suggestion: 'Write it as in a zone file, such as "example.com. IN A 1.2.3.4".' });
  });
}

/** A rule without conditions catches everything, so the rules behind it never run. */
function checkReach(rules: readonly (readonly [number, JsonObject])[], base: string, dns: boolean, report: Report): void {
  for (const [position, [index, rule]] of rules.entries()) {
    const action = asString(rule.action);
    if (!FINAL_ACTIONS.has(action) || rule.invert === true || hasConditions(rule, dns) || position === rules.length - 1) continue;
    if (action === "respond" || (action === "" && asString(rule[dns ? "server" : "outbound"]) === "")) continue;
    report.warn({ code: "SBK_RULE_UNREACHABLE", path: joinPointer(base, index), message: "This rule has no conditions and takes everything, so the rules after it never run.", suggestion: `Move it to the end, or use ${dns ? "dns" : "route"}.final.` });
    return;
  }
}

export function checkRouteRule(rule: JsonObject, path: string, report: Report): void {
  checkRule(rule, path, "route", report);
}

const DNS_ADDRESS_TYPES: ReadonlySet<string> = new Set(["udp", "tcp", "tls", "quic", "https", "h3"]);

function resolverOf(server: JsonObject): string {
  return asString(server.domain_resolver) || asString(asObject(server.domain_resolver).server);
}

/** DNS servers whose addresses need each other. */
function checkDnsCycles(servers: readonly (readonly [number, JsonObject])[], report: Report): void {
  const next = new Map(servers.map(([index, server]) => [asString(server.tag) || String(index), resolverOf(server)]));
  const reported = new Set<string>();
  for (const [index, server] of servers) {
    const start = asString(server.tag) || String(index);
    const trail = [start];
    for (let tag = next.get(start); tag && !reported.has(tag); tag = next.get(tag)) {
      if (tag === start) {
        report.error({ code: "SBK_DNS_CYCLE", category: "reference", path: joinPointer("/dns/servers", index, "domain_resolver"), message: `These DNS servers need each other: ${[...trail, start].join(" → ")}.`, suggestion: "Give one of them an IP address." });
        trail.forEach((item) => reported.add(item));
        break;
      }
      if (trail.includes(tag)) break;
      trail.push(tag);
    }
  }
}

function checkDnsServers(dns: JsonObject, report: Report): void {
  const servers = sectionItems(dns, "servers");
  const typeOf = new Map(servers.map(([index, server]) => [asString(server.tag) || String(index), asString(server.type)]));
  const fakeip = servers.filter(([, server]) => server.type === "fakeip");
  for (const [index] of fakeip.slice(1)) report.error({ code: "SBK_DNS_FAKEIP", path: joinPointer("/dns/servers", index), message: "Only one fakeip server is possible." });
  checkDnsCycles(servers, report);
  if (dns.optimistic === true || asObject(dns.optimistic).enabled === true) {
    for (const name of ["disable_cache", "disable_expire"]) {
      if (dns[name] === true) report.error({ code: "SBK_DNS_OPTIMISTIC", path: joinPointer("/dns", name), message: `${name} cannot be used with optimistic.` });
    }
  }
  const first = servers[0];
  const final = asString(dns.final);
  if (final !== "" ? typeOf.get(final) === "fakeip" : first?.[1].type === "fakeip") {
    report.error({ code: "SBK_DNS_FAKEIP", path: "/dns/final", message: "The default DNS server cannot be fakeip.", suggestion: "Point dns.final at a real server and choose fakeip in a rule." });
  }
  for (const [index, server] of servers) {
    const at = joinPointer("/dns/servers", index);
    if (DNS_ADDRESS_TYPES.has(asString(server.type))) {
      const address = asString(server.server);
      if (address === "") {
        report.error({ code: "SBK_DNS_ADDRESS", path: joinPointer(at, "server"), message: "The DNS server needs an address.", suggestion: "Set server, such as 1.1.1.1." });
      } else if (!parseIp(address) && asString(server.detour) === "" && !hasResolver(server)) {
        report.error({ code: "SBK_DNS_RESOLVER", path: joinPointer(at, "domain_resolver"), message: `Something has to look up ${address} first.`, suggestion: "Set domain_resolver to the tag of a DNS server with an IP address, or use an address here." });
      }
    }
    if (server.type === "fakeip" && asString(server.inet4_range) === "" && asString(server.inet6_range) === "") {
      report.error({ code: "SBK_DNS_FAKEIP", path: at, message: "fakeip needs inet4_range or inet6_range.", suggestion: "Use 198.18.0.0/15 and fc00::/18." });
    }
  }
}

/** The checks sing-box makes for rules that look at the answer of another DNS server. */
function checkDnsResponses(rules: readonly (readonly [number, JsonObject])[], report: Report): void {
  const defined = new Set<string>();
  let anonymous = false;
  for (const [index, rule] of rules) {
    const base = joinPointer("/dns/rules", index);
    walk(rule, base, (item, at) => {
      const match = item.match_response;
      if (item.race === true && item.type !== "logical" && (match === undefined || match === null || match === false || match === "")) {
        report.error({ code: "SBK_DNS_RESPONSE", path: joinPointer(at, "race"), message: "race needs match_response." });
      }
      const tag = asString(match);
      if (tag !== "") {
        if (!defined.has(tag)) report.error({ code: "SBK_DNS_RESPONSE", path: joinPointer(at, "match_response"), message: `No evaluate rule before this one has the tag "${tag}".` });
      } else if ((match === true || (item.action === "respond" && at === base)) && !anonymous) {
        report.error({ code: "SBK_DNS_RESPONSE", path: at, message: "This rule looks at a DNS answer, but no rule before it has the action evaluate without a tag." });
      }
    });
    if (rule.action !== "evaluate") continue;
    const tag = asString(rule.tag);
    if (tag === "") anonymous = true;
    else if (defined.has(tag)) report.error({ code: "SBK_DNS_RESPONSE", path: joinPointer(base, "tag"), message: `The evaluate tag "${tag}" is used twice.` });
    defined.add(tag);
  }
}

export function checkRules({ config, report }: ValidationContext): void {
  const route = asObject(config.route);
  const dns = asObject(config.dns);
  const routeRules = sectionItems(route, "rules");
  const dnsRules = sectionItems(dns, "rules");
  for (const [index, rule] of routeRules) checkRule(rule, joinPointer("/route/rules", index), "route", report);
  for (const [index, rule] of dnsRules) checkRule(rule, joinPointer("/dns/rules", index), "dns", report);
  checkReach(routeRules, "/route/rules", false, report);
  checkReach(dnsRules, "/dns/rules", true, report);
  checkDnsServers(dns, report);
  checkDnsResponses(dnsRules, report);
  checkDnsMode(config, report);
  for (const [index, set] of sectionItems(route, "rule_set")) checkRuleSet(set, joinPointer("/route/rule_set", index), report);
  if (asString(route.default_network_strategy) !== "" && route.auto_detect_interface !== true) {
    report.error({ code: "SBK_ROUTE_NETWORK_STRATEGY", path: "/route/default_network_strategy", message: "default_network_strategy needs auto_detect_interface." });
  }
}

function checkRuleSet(set: JsonObject, path: string, report: Report): void {
  const type = asString(set.type) || "inline";
  if (type === "inline") {
    if (asList(set.rules).length === 0) report.error({ code: "SBK_RULE_SET_EMPTY", path: joinPointer(path, "rules"), message: "An inline rule set needs rules." });
    for (const [index, rule] of sectionItems(set, "rules")) checkRule(rule, joinPointer(path, "rules", index), "headless", report);
    return;
  }
  const source = asString(set[type === "local" ? "path" : "url"]);
  if (source === "") {
    report.error({ code: "SBK_RULE_SET_SOURCE", path: joinPointer(path, type === "local" ? "path" : "url"), message: `A ${type} rule set needs ${type === "local" ? "a path" : "a URL"}.` });
  } else if (asString(set.format) === "" && !/\.(json|srs)$/.test(source.split(/[?#]/)[0] ?? "")) {
    report.error({ code: "SBK_RULE_SET_FORMAT", path: joinPointer(path, "format"), message: "The format is not clear from the name.", suggestion: 'Set format to "binary" for .srs files or to "source" for JSON.' });
  }
}
