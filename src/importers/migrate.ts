import { makeIssue } from "../core/issues.js";
import { parseIp } from "../core/ip.js";
import { asList, asObject, asString, asStrings, cloneJson, isJsonObject, joinPointer } from "../core/json.js";
import type { SingboxConfig } from "../core/generated-types.js";
import type { Issue, JsonObject, JsonValue } from "../core/types.js";
import { freeTag, sectionItems } from "../singbox/access.js";
import { hasResolver } from "../validate/deprecations.js";
import { ADDRESS_FIELDS, findNewDnsMode, isGeoIp, matchesResponse } from "../validate/dns-mode.js";

type Draft = { [key: string]: JsonValue | undefined };

export type MigrationResult = {
  readonly config: SingboxConfig;
  /**
   * What was changed (`info`) and what a person has to look at (`warning`). Paths point into the given config.
   */
  readonly changes: Issue[];
};

const MIGRATION = "https://sing-box.sagernet.org/migration";

const RCODES: Readonly<Record<string, string>> = { success: "NOERROR", format_error: "FORMERR", server_failure: "SERVFAIL", name_error: "NXDOMAIN", not_implemented: "NOTIMP", refused: "REFUSED" };

const GEO_URL = { geoip: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/", geosite: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/" } as const;

/** Whether the field says something. sing-box treats false, 0, "" and an empty list like a missing field. */
function isSet(value: JsonValue | undefined): boolean {
  return Array.isArray(value) ? value.length > 0 : isJsonObject(value) ? Object.keys(value).length > 0 : Boolean(value);
}

function take(item: Draft, name: string): JsonValue | undefined {
  const value = item[name];
  delete item[name];
  return isSet(value) ? value : undefined;
}

class Migration {
  readonly changes: Issue[] = [];
  /** Rules that do what fields of inbounds did before. They run before all others. */
  readonly #first: Draft[] = [];

  constructor(readonly config: Draft) {}

  done(path: string, message: string, anchor?: string): void {
    this.changes.push(makeIssue({ code: "SBK_MIGRATED", severity: "info", category: "import", path, message, ...(anchor ? { url: `${MIGRATION}/#${anchor}` } : {}) }));
  }

  manual(path: string, message: string, suggestion?: string): void {
    this.changes.push(makeIssue({ code: "SBK_MIGRATION_MANUAL", severity: "warning", category: "import", path, message, ...(suggestion ? { suggestion } : {}) }));
  }

  run(): void {
    this.#inbounds();
    this.#outbounds();
    this.#geo();
    this.#dnsServers();
    this.#dnsRules();
    this.#newDnsMode();
    this.#domainStrategy();
    this.#defaultResolver();
    this.#cacheFile();
    this.#ruleSetDownloads();
    if (this.#first.length > 0) this.#section("route").rules = [...this.#first, ...asList(asObject(this.config.route).rules)] as JsonValue[];
  }

  /** An object of the config, made when it is not there. */
  #section(name: string): Draft {
    if (!isJsonObject(this.config[name])) this.config[name] = {};
    return this.config[name] as Draft;
  }

  #items(name: string, parent: Draft = this.config): (readonly [number, Draft])[] {
    return sectionItems(parent, name) as (readonly [number, Draft])[];
  }

  #push(parent: Draft, name: string, item: Draft): void {
    parent[name] = [...asList(parent[name]), item as JsonValue];
  }

  #tags(): string[] {
    return ["inbounds", "outbounds", "endpoints"].flatMap((section) => this.#items(section).map(([, item]) => asString(item.tag)));
  }

  /** Where connections go that no rule takes. Undefined when it is a direct outbound without options. */
  #defaultOutbound(): string | undefined {
    const tag = asString(asObject(this.config.route).final) || asString(this.#items("outbounds")[0]?.[1].tag);
    return tag === "" || this.#isPlainDirect(tag) ? undefined : tag;
  }

  #isPlainDirect(tag: string): boolean {
    const outbound = this.#items("outbounds").find(([, item]) => item.tag === tag)?.[1];
    return outbound?.type === "direct" && Object.entries(outbound).every(([name, value]) => name === "type" || name === "tag" || !isSet(value));
  }

  // Inbounds

  #inbounds(): void {
    const rules = new Map<string, { readonly rule: Draft; readonly tags: string[] }>();
    const add = (tag: string, rule: Draft): void => {
      const key = JSON.stringify(rule);
      const entry = rules.get(key) ?? { rule, tags: [] };
      entry.tags.push(tag);
      rules.set(key, entry);
    };
    for (const [index, inbound] of this.#items("inbounds")) {
      const path = joinPointer("/inbounds", index);
      this.#tun(inbound, path);
      this.#hysteria(inbound, path);
      this.#acme(inbound, path);
      const [sniff, override, timeout] = [take(inbound, "sniff"), take(inbound, "sniff_override_destination"), take(inbound, "sniff_timeout")];
      const [strategy, unmapping] = [take(inbound, "domain_strategy"), take(inbound, "udp_disable_domain_unmapping")];
      if (!sniff && !strategy && !unmapping) continue;
      if (asString(inbound.tag) === "") inbound.tag = freeTag(`${asString(inbound.type)}-in`, this.#tags());
      const tag = asString(inbound.tag);
      if (sniff) add(tag, { action: "sniff", ...(timeout ? { timeout } : {}) });
      if (strategy) add(tag, { action: "resolve", strategy });
      if (unmapping) add(tag, { action: "route-options", udp_disable_domain_unmapping: true });
      this.done(path, "Sniffing, domain_strategy and udp_disable_domain_unmapping of the inbound are route rules now.", "migrate-legacy-inbound-fields-to-rule-actions");
      if (sniff && override) this.manual(joinPointer(path, "sniff_override_destination"), "sing-box cannot replace the destination by the sniffed domain any more.", "Rules still see the sniffed domain, so most configs do not need it.");
    }
    // Sniffing came first, then the domain was resolved.
    const order = ["sniff", "resolve", "route-options"];
    for (const { rule, tags } of [...rules.values()].sort((left, right) => order.indexOf(left.rule.action as string) - order.indexOf(right.rule.action as string))) {
      this.#first.push({ inbound: tags, ...rule });
    }
  }

  #tun(inbound: Draft, path: string): void {
    if (inbound.type !== "tun") return;
    for (const name of ["address", "route_address", "route_exclude_address"]) {
      const old = ["inet4", "inet6"].flatMap((family) => asList(take(inbound, `${family}_${name}`)));
      if (old.length === 0) continue;
      inbound[name] = [...asList(inbound[name]), ...old];
      this.done(joinPointer(path, name), `The IPv4 and IPv6 fields are one list now: ${name}.`, "tun-address-fields-are-merged");
    }
    if (take(inbound, "gso")) this.done(joinPointer(path, "gso"), "Removed gso, which is always on.");
  }

  #hysteria(item: Draft, path: string): void {
    if (item.type !== "hysteria") return;
    const names = { recv_window_conn: "connection_receive_window", recv_window_client: "stream_receive_window", recv_window: "stream_receive_window", max_conn_client: "max_concurrent_streams", disable_mtu_discovery: "disable_path_mtu_discovery" };
    for (const [old, name] of Object.entries(names)) {
      const value = take(item, old);
      if (value === undefined) continue;
      if (!isSet(item[name])) item[name] = value;
      this.done(joinPointer(path, old), `${old} is called ${name} now.`);
    }
  }

  #acme(inbound: Draft, path: string): void {
    if (!isJsonObject(inbound.tls)) return;
    const tls = inbound.tls as Draft;
    const acme = take(tls, "acme");
    if (!isJsonObject(acme) || asStrings(acme.domain).length === 0) return;
    // Inbounds with the same options share one provider, and so one account and one order.
    const known = this.#items("certificate_providers").find(([, item]) => JSON.stringify({ ...item, type: undefined, tag: undefined }) === JSON.stringify(acme))?.[1];
    const tag = asString(known?.tag) || freeTag("acme", this.#items("certificate_providers").map(([, item]) => asString(item.tag)));
    if (!known) this.#push(this.config, "certificate_providers", { type: "acme", tag, ...acme });
    tls.certificate_provider = tag;
    this.done(joinPointer(path, "tls", "acme"), `The ACME options are the certificate provider "${tag}" now.`, "migrate-inline-acme-to-certificate-provider");
  }

  // Outbounds

  #outbounds(): void {
    const items = this.#items("outbounds");
    const firstTag = asString(items[0]?.[1].tag);
    const removed = new Set<Draft>();
    for (const [index, outbound] of items) {
      const path = joinPointer("/outbounds", index);
      const tag = asString(outbound.tag);
      this.#hysteria(outbound, path);
      if (outbound.type === "dns") {
        removed.add(outbound);
        this.#replaceTarget(tag, () => ({ action: "hijack-dns" }));
        this.done(path, "The dns outbound is the rule action hijack-dns now.", "migrate-legacy-special-outbounds-to-rule-actions");
        this.#reportOtherUses(tag, path, "The dns outbound is gone");
      } else if (outbound.type === "wireguard") {
        removed.add(outbound);
        this.#wireguard(outbound, path);
      } else if (outbound.type === "direct") {
        const override = { override_address: take(outbound, "override_address"), override_port: take(outbound, "override_port") };
        const set = Object.fromEntries(Object.entries(override).filter(([, value]) => value !== undefined)) as Draft;
        if (Object.keys(set).length === 0) continue;
        this.#replaceTarget(tag, (rule) => ({ ...rule, ...set }));
        if ((asString(asObject(this.config.route).final) || firstTag) === tag) this.#push(this.#section("route"), "rules", { action: "route-options", ...set });
        this.done(path, "The rules that use this outbound replace the destination now.", "migrate-destination-override-fields-to-route-options");
        this.#reportOtherUses(tag, path, "The outbound does not replace the destination any more", ["final"]);
      }
    }
    if (removed.size === 0) return;
    const left = asList(this.config.outbounds).filter((item) => !removed.has(item as Draft));
    if (left.length > 0) this.config.outbounds = left;
    else delete this.config.outbounds;
    // The first outbound takes what no rule takes. That must not change by itself.
    const first = items[0]?.[1];
    const route = this.#section("route");
    if (first && removed.has(first) && first.type === "wireguard" && asString(route.final) === "") route.final = asString(first.tag);
  }

  /** Changes the route rules that send to an outbound. */
  #replaceTarget(tag: string, change: (rule: Draft) => Draft): void {
    if (tag === "" || !isJsonObject(this.config.route)) return;
    const route = this.config.route as Draft;
    if (!Array.isArray(route.rules)) return;
    route.rules = (route.rules as JsonValue[]).map((rule) => {
      if (!isJsonObject(rule) || rule.outbound !== tag || (isSet(rule.action) && rule.action !== "route")) return rule;
      const { outbound, action: _action, ...conditions } = rule;
      const next = change({ outbound });
      return { ...conditions, ...next } as JsonValue;
    });
  }

  #reportOtherUses(tag: string, path: string, reason: string, allowed: readonly string[] = []): void {
    if (tag === "") return;
    const uses = this.#items("outbounds").some(([, item]) => item.detour === tag || asStrings(item.outbounds).includes(tag)) || (!allowed.includes("final") && asObject(this.config.route).final === tag);
    if (uses) this.manual(path, `${reason}, but a group, a detour or route.final still names "${tag}".`, "Choose another outbound there.");
  }

  #wireguard(outbound: Draft, path: string): void {
    const { type: _type, tag, server, server_port, system_interface, interface_name, local_address, peer_public_key, pre_shared_key, reserved, peers, gso: _gso, network, ...rest } = outbound;
    const everything = ["0.0.0.0/0", "::/0"];
    const peer = (item: Draft): Draft => {
      const { server: address, server_port: port, allowed_ips, ...others } = item;
      return { address, port, allowed_ips: isSet(allowed_ips) ? allowed_ips : everything, ...others };
    };
    const single: Draft = { server, server_port, public_key: peer_public_key };
    if (isSet(pre_shared_key)) single.pre_shared_key = pre_shared_key;
    if (isSet(reserved)) single.reserved = reserved;
    const list = sectionItems({ peers }, "peers").map(([, item]) => peer(item as Draft));
    const endpoint: Draft = { type: "wireguard", tag, address: local_address, ...rest, peers: (list.length > 0 ? list : [peer(single)]) as JsonValue[] };
    if (isSet(system_interface)) endpoint.system = system_interface;
    if (isSet(interface_name)) endpoint.name = interface_name;
    this.#push(this.config, "endpoints", Object.fromEntries(Object.entries(endpoint).filter(([, value]) => value !== undefined)) as Draft);
    this.done(path, "The WireGuard outbound is an endpoint now, with the same tag.", "migrate-wireguard-outbound-to-endpoint");
    if (isSet(network)) this.manual(joinPointer(path, "network"), "WireGuard endpoints have no network option.", "Use a route rule with network instead.");
  }

  // GeoIP and Geosite

  #geo(): void {
    const route = asObject(this.config.route) as Draft;
    const detours = { geoip: "", geosite: "" };
    for (const name of ["geoip", "geosite"] as const) {
      const options = take(route, name);
      if (isJsonObject(options)) {
        detours[name] = asString(options.download_detour);
        if (isSet(options.path) || isSet(options.download_url)) this.manual(joinPointer("/route", name), `sing-box does not read ${name} databases any more, so the own file or address is not used.`, "Point the new rule sets to your own files.");
      }
    }
    const needed = new Map<string, Draft>();
    const setFor = (kind: "geoip" | "geosite", code: string): string => {
      const tag = `${kind}-${code.toLowerCase()}`;
      const url = `${GEO_URL[kind]}${encodeURI(tag)}.srs`;
      needed.set(tag, { type: "remote", tag, format: "binary", url, ...(detours[kind] ? { download_detour: detours[kind] } : {}) });
      return tag;
    };
    for (const section of ["route", "dns"]) {
      const parent = this.config[section];
      if (!isJsonObject(parent) || !Array.isArray(parent.rules)) continue;
      (parent as Draft).rules = (parent.rules as JsonValue[]).map((rule, index) => {
        if (!isJsonObject(rule)) return rule;
        const path = joinPointer(`/${section}/rules`, index);
        const next = geoRule(rule as Draft, setFor);
        if (next === rule) return rule;
        this.done(path, "geoip and geosite are rule sets now.", "migrate-geoip-to-rule-sets");
        return next as JsonValue;
      });
    }
    if (needed.size === 0) return;
    const target = this.#section("route");
    const known = new Set(this.#items("rule_set", target).map(([, item]) => asString(item.tag)));
    for (const [tag, set] of needed) if (!known.has(tag)) this.#push(target, "rule_set", set);
  }

  // DNS

  #dnsServers(): void {
    if (!isJsonObject(this.config.dns)) return;
    const dns = this.config.dns as Draft;
    const fakeip = take(dns, "fakeip");
    const servers = this.#items("servers", dns);
    const defaultTag = asString(dns.final) || asString(servers[0]?.[1].tag);
    const isDefault = (server: Draft, index: number): boolean => (asString(dns.final) === "" ? index === servers[0]?.[0] : server.tag === dns.final);
    const refusals: { readonly server: Draft; readonly rcode: string; readonly isDefault: boolean }[] = [];
    for (const [index, server] of servers) {
      const path = joinPointer("/dns/servers", index);
      if (!isSet(server.address) || (isSet(server.type) && server.type !== "legacy")) continue;
      const address = asString(server.address);
      const options = { strategy: take(server, "strategy"), client_subnet: take(server, "client_subnet") };
      const wasDefault = isDefault(server, index);
      const rcode = /^rcode:\/\/(\w+)$/.exec(address)?.[1];
      if (rcode !== undefined) {
        refusals.push({ server, rcode: RCODES[rcode] ?? "REFUSED", isDefault: wasDefault });
        this.done(path, "The rcode server is the DNS rule action predefined now.", "migrate-to-new-dns-server-formats");
        continue;
      }
      const next = this.#dnsServer(server, address, path, asObject(fakeip));
      if (!next) continue;
      for (const name of Object.keys(server)) delete server[name];
      Object.assign(server, next);
      this.done(path, `The DNS server has the type ${asString(next.type)} now.`, "migrate-to-new-dns-server-formats");
      this.#moveServerOptions(dns, asString(server.tag), options, wasDefault, servers.length);
    }
    if (isSet(fakeip) && !servers.some(([, server]) => server.type === "fakeip")) this.done("/dns/fakeip", "Removed the FakeIP ranges, because no server used them.");
    if (refusals.length === 0) return;
    const gone = new Set(refusals.map((item) => item.server));
    const left = asList(dns.servers).filter((item) => !gone.has(item as Draft));
    dns.servers = left.length > 0 ? left : [{ type: "local", tag: "local" }];
    for (const { server, rcode, isDefault: last } of refusals) {
      const tag = asString(server.tag);
      if (tag !== "" && Array.isArray(dns.rules)) {
        dns.rules = (dns.rules as JsonValue[]).map((rule) => {
          if (!isJsonObject(rule) || rule.server !== tag) return rule;
          const { server: _server, action: _action, disable_cache: _cache, rewrite_ttl: _ttl, client_subnet: _subnet, strategy: _strategy, ...conditions } = rule;
          return { ...conditions, action: "predefined", rcode };
        });
      }
      if (last) this.#push(dns, "rules", { action: "predefined", rcode });
    }
    if (refusals.some((item) => item.isDefault) && asString(dns.final) === defaultTag) delete dns.final;
  }

  #dnsServer(server: Draft, address: string, path: string, fakeip: JsonObject): Draft | undefined {
    const { address: _address, type: _type, tag, address_resolver, address_strategy, address_fallback_delay, detour, ...rest } = server;
    const base: Draft = tag === undefined ? {} : { tag };
    if (address === "local") return { type: "local", ...base, ...rest };
    if (address === "fakeip") return { type: "fakeip", ...base, inet4_range: fakeip.inet4_range ?? "198.18.0.0/15", inet6_range: fakeip.inet6_range ?? "fc00::/18", ...rest };
    const parsed = parseDnsAddress(address);
    if (!parsed) {
      this.manual(joinPointer(path, "address"), `The kit cannot read the DNS address ${JSON.stringify(address)}.`, "Write the server with a type, such as udp, tls or https.");
      return undefined;
    }
    if (parsed.type === "dhcp") return { type: "dhcp", ...base, ...(parsed.server === "auto" ? {} : { interface: parsed.server }), ...rest };
    const next: Draft = { type: parsed.type, ...base, server: parsed.server };
    if (parsed.port !== undefined) next.server_port = parsed.port;
    if (parsed.path !== undefined && parsed.path !== "/dns-query") next.path = parsed.path;
    // Before, a server without detour used the default outbound. Now it connects by itself.
    const way = asString(detour) || this.#defaultOutbound();
    if (way !== undefined && !this.#isPlainDirect(way)) next.detour = way;
    if (parseIp(parsed.server) === undefined && isSet(address_resolver)) next.domain_resolver = isSet(address_strategy) ? { server: address_resolver, strategy: address_strategy } : address_resolver;
    if (isSet(address_fallback_delay)) next.fallback_delay = address_fallback_delay;
    return { ...next, ...rest };
  }

  /** Servers have no strategy and client_subnet any more. Rules and the DNS section have. */
  #moveServerOptions(dns: Draft, tag: string, options: Draft, isDefault: boolean, servers: number): void {
    const set = Object.fromEntries(Object.entries(options).filter(([, value]) => value !== undefined)) as Draft;
    if (Object.keys(set).length === 0) return;
    if (tag !== "" && Array.isArray(dns.rules)) dns.rules = (dns.rules as JsonValue[]).map((rule) => (isJsonObject(rule) && rule.server === tag ? ({ ...set, ...rule } as JsonValue) : rule));
    if (!isDefault) return;
    if (servers === 1 || tag === "") for (const [name, value] of Object.entries(set)) dns[name] ??= value;
    // A last rule keeps the options away from the other servers.
    else this.#push(dns, "rules", { action: "route", server: tag, ...set });
  }

  #dnsRules(): void {
    if (!isJsonObject(this.config.dns)) return;
    const dns = this.config.dns as Draft;
    if (take(dns, "independent_cache")) this.done("/dns/independent_cache", "Removed independent_cache. The cache is always kept apart by server.", "migrate-independent-dns-cache");
    if (!Array.isArray(dns.rules)) return;
    const left: JsonValue[] = [];
    for (const [index, rule] of (dns.rules as JsonValue[]).entries()) {
      const outbounds = isJsonObject(rule) ? asStrings(rule.outbound) : [];
      if (!isJsonObject(rule) || outbounds.length === 0) {
        left.push(rule);
        continue;
      }
      const path = joinPointer("/dns/rules", index);
      const { outbound: _outbound, action, server, strategy, client_subnet, rewrite_ttl, disable_cache, ...conditions } = rule;
      if (Object.values(conditions).some(isSet) || (isSet(action) && action !== "route") || !isSet(server)) {
        left.push(rule);
        this.manual(path, "This DNS rule has outbound and something else, which domain_resolver cannot say.", "Set domain_resolver in the outbounds it is meant for, then remove outbound here.");
        continue;
      }
      const options = Object.entries({ strategy, client_subnet, rewrite_ttl, disable_cache }).filter(([, value]) => isSet(value));
      const resolver: JsonValue = options.length === 0 ? (server as string) : { server: server as string, ...(Object.fromEntries(options) as JsonObject) };
      if (outbounds.includes("any")) {
        const route = this.#section("route");
        if (!hasResolver({ domain_resolver: route.default_domain_resolver })) route.default_domain_resolver = resolver;
      } else {
        for (const section of ["outbounds", "endpoints"]) {
          for (const [, item] of this.#items(section)) if (outbounds.includes(asString(item.tag)) && !hasResolver(item)) item.domain_resolver = resolver;
        }
      }
      this.done(path, "The DNS rule for outbounds is a domain_resolver now.", "migrate-outbound-dns-rule-items-to-domain-resolver");
    }
    if (left.length > 0) dns.rules = left;
    else delete dns.rules;
  }

  /**
   * One rule with query_type or ip_version is enough for sing-box 1.14 to refuse strategies and address conditions in
   * all DNS rules. Then they get the new form. Otherwise they still work, and stay.
   */
  #newDnsMode(): void {
    if (findNewDnsMode(this.config) === undefined) return;
    const dns = this.config.dns as Draft;
    const rules: JsonValue[] = [];
    let answers = 0;
    const url = "migrate-address-filter-fields-to-response-matching";
    for (const [index, input] of asList(dns.rules).entries()) {
      if (!isJsonObject(input)) {
        rules.push(input);
        continue;
      }
      const path = joinPointer("/dns/rules", index);
      const rule: Draft = { ...input };
      if (take(rule, "rule_set_ip_cidr_accept_empty")) this.manual(joinPointer(path, "rule_set_ip_cidr_accept_empty"), "Empty answers do not match this rule any more.");
      const strategy = asString(take(rule, "strategy"));
      if (strategy !== "") {
        rules.push(...this.#refusedFamily(rule, strategy, path, url));
        // Without its strategy, a last rule for the default server says nothing.
        if (index === asList(dns.rules).length - 1 && Object.keys(rule).every((name) => name === "action" || name === "server") && this.#isDefaultServer(dns, rule.server)) continue;
      }
      const filter = matchesResponse(rule) ? undefined : addressFilter(rule);
      if (filter === undefined) {
        rules.push(rule as JsonValue);
        continue;
      }
      if (filter === "unclear") {
        rules.push(rule as JsonValue);
        this.manual(path, "This DNS rule looks at the addresses of an answer in a way the kit cannot translate.", "Put an evaluate rule before it, and set match_response here.");
        continue;
      }
      // Ask first, look at the answer, and use it when it matches. That is what the old rule did.
      answers += 1;
      const tag = `answer-${answers}`;
      rules.push({ ...filter.conditions, ...filter.options, action: "evaluate", tag } as JsonValue, { match_response: tag, ...filter.addresses, action: "respond" } as JsonValue);
      this.done(path, "The DNS rule asks with evaluate first, and looks at the answer with match_response.", url);
    }
    if (rules.length > 0) dns.rules = rules;
    else delete dns.rules;
  }

  #isDefaultServer(dns: Draft, server: JsonValue | undefined): boolean {
    return (asString(dns.final) || asString(this.#items("servers", dns)[0]?.[1].tag)) === server;
  }

  /** "Only IPv4" is an empty answer to questions for IPv6 addresses. */
  #refusedFamily(rule: Draft, strategy: string, path: string, url: string): JsonValue[] {
    const refused = strategy === "ipv4_only" ? "AAAA" : strategy === "ipv6_only" ? "A" : undefined;
    if (refused === undefined) {
      this.manual(joinPointer(path, "strategy"), `A DNS rule cannot say ${strategy} any more.`, "Set dns.strategy, which counts for all servers.");
      return [];
    }
    this.done(joinPointer(path, "strategy"), `The strategy ${strategy} is a rule with an empty answer for ${refused} questions now.`, url);
    const asked = asList(rule.query_type);
    if (asked.length > 0 && !asked.includes(refused)) return [];
    const conditions = Object.fromEntries(Object.entries(rule).filter(([name]) => !DNS_ACTION_FIELDS.has(name) && !(ADDRESS_FIELDS as readonly string[]).includes(name)));
    if (rule.type === "logical" || rule.invert === true) return [{ type: "logical", mode: "and", rules: [conditions, { query_type: [refused] }], action: "predefined" } as JsonValue];
    return [{ ...conditions, query_type: [refused], action: "predefined" } as JsonValue];
  }

  /** Everything that opens connections and may have a domain_strategy. */
  #dialers(): (readonly [string, Draft])[] {
    const dialers = ["outbounds", "endpoints", "http_clients"].flatMap((section) => this.#items(section).map(([index, item]) => [joinPointer("", section, index), item] as const));
    if (isJsonObject(this.config.dns)) dialers.push(...this.#items("servers", this.config.dns as Draft).map(([index, item]) => [joinPointer("/dns/servers", index), item] as const));
    if (isJsonObject(this.config.ntp)) dialers.push(["/ntp", this.config.ntp as Draft]);
    for (const [index, inbound] of this.#items("inbounds")) {
      const reality = asObject(asObject(inbound.tls).reality);
      if (isJsonObject(reality.handshake)) dialers.push([joinPointer("/inbounds", index, "tls", "reality", "handshake"), reality.handshake as Draft]);
      if (inbound.type === "shadowtls" && isJsonObject(inbound.handshake)) dialers.push([joinPointer("/inbounds", index, "handshake"), inbound.handshake as Draft]);
    }
    return dialers;
  }

  #domainStrategy(): void {
    for (const [path, dialer] of this.#dialers()) {
      const strategy = take(dialer, "domain_strategy");
      if (strategy === undefined) continue;
      const own = isJsonObject(dialer.domain_resolver) ? dialer.domain_resolver : asString(dialer.domain_resolver) === "" ? undefined : { server: dialer.domain_resolver as string };
      const server = asString(dialer.server);
      // The strategy is only about names. An address needs none.
      const isUsed = own !== undefined || dialer.type === "direct" || Array.isArray(dialer.peers) || (server !== "" && parseIp(server) === undefined) || path.startsWith("/http_clients");
      if (isUsed) dialer.domain_resolver = { ...(own ?? this.#sharedResolver()), ...(isSet(own?.strategy) ? {} : { strategy }) } as JsonObject;
      this.done(joinPointer(path, "domain_strategy"), "domain_strategy is a part of domain_resolver now.", "migrate-outbound-domain-strategy-option-to-domain-resolver");
    }
  }

  /** The resolver for everything that has none, as an object. */
  #sharedResolver(): JsonObject {
    const current = asObject(this.config.route).default_domain_resolver;
    if (isJsonObject(current)) return current;
    return { server: asString(current) || this.#bootstrapServer() };
  }

  /** A DNS server that works before any outbound does. The local one is added when there is none. */
  #bootstrapServer(): string {
    const dns = this.#section("dns");
    const usable = this.#items("servers", dns).map(([, item]) => item).filter((item) => asString(item.tag) !== "" && !isSet(item.detour) && (item.type === "local" || item.type === "dhcp" || (isSet(item.server) && parseIp(asString(item.server)) !== undefined)));
    const chosen = usable.find((item) => item.tag === dns.final) ?? usable[0];
    if (chosen) return asString(chosen.tag);
    const tag = freeTag("local", this.#items("servers", dns).map(([, item]) => asString(item.tag)));
    // At the end, because the first server is the default one.
    this.#push(dns, "servers", { type: "local", tag });
    return tag;
  }

  /** With more than one DNS server, sing-box wants to know which one finds the addresses of outbounds. */
  #defaultResolver(): void {
    if (this.#items("servers", asObject(this.config.dns) as Draft).length < 2) return;
    if (hasResolver({ domain_resolver: asObject(this.config.route).default_domain_resolver })) return;
    const needs = this.#dialers().some(([path, item]) => {
      if (path.startsWith("/dns/") || hasResolver(item) || isSet(item.detour)) return false;
      const servers = [asString(item.server), ...sectionItems(item, "peers").map(([, peer]) => asString(peer.address))];
      return item.type === "direct" || servers.some((server) => server !== "" && parseIp(server) === undefined);
    });
    if (!needs && this.#items("outbounds").length + this.#items("endpoints").length > 0) return;
    const server = this.#bootstrapServer();
    this.#section("route").default_domain_resolver = server;
    this.done("/route/default_domain_resolver", `Outbounds find their servers with the DNS server "${server}" now.`, "migrate-outbound-dns-rule-items-to-domain-resolver");
  }

  // Everything else

  #cacheFile(): void {
    if (!isJsonObject(this.config.experimental)) return;
    const experimental = this.config.experimental as Draft;
    if (isJsonObject(experimental.clash_api)) {
      const api = experimental.clash_api as Draft;
      const [path, id, fakeip] = [take(api, "cache_file"), take(api, "cache_id"), take(api, "store_fakeip")];
      const stored = [take(api, "store_mode"), take(api, "store_selected")].some(Boolean);
      if (stored || fakeip || path || id) {
        const cache = { enabled: true, ...(path ? { path } : {}), ...(id ? { cache_id: id } : {}), ...(fakeip ? { store_fakeip: true } : {}) };
        experimental.cache_file = { ...cache, ...asObject(experimental.cache_file) } as JsonObject;
        this.done("/experimental/clash_api", "The cache file has its own section now.", "migrate-cache-file-from-clash-api-to-independent-options");
      }
    }
    if (!isJsonObject(experimental.cache_file)) return;
    const cache = experimental.cache_file as Draft;
    if (take(cache, "store_rdrc")) {
      cache.store_dns = true;
      this.done("/experimental/cache_file/store_rdrc", "store_rdrc is store_dns now.", "migrate-store_rdrc");
    }
  }

  #ruleSetDownloads(): void {
    if (!isJsonObject(this.config.route)) return;
    const route = this.config.route as Draft;
    const hasDefault = isSet(route.default_http_client) || this.#items("http_clients").length > 0;
    for (const [index, set] of this.#items("rule_set", route)) {
      const detour = take(set, "download_detour");
      if (set.type !== "remote" || isSet(set.http_client) || (detour === undefined && hasDefault)) continue;
      const way = detour === undefined ? this.#defaultOutbound() : asString(detour);
      set.http_client = this.#httpClient(way === undefined || this.#isPlainDirect(way) ? undefined : way);
      this.done(joinPointer("/route/rule_set", index), `The rule set is downloaded with the HTTP client "${set.http_client}" now.`);
    }
  }

  #httpClient(detour: string | undefined): string {
    const clients = this.#items("http_clients");
    const tag = `download-${detour ?? "direct"}`;
    const known = clients.find(([, client]) => client.tag === tag)?.[1];
    if (known && known.detour === detour) return tag;
    const free = freeTag(tag, clients.map(([, client]) => asString(client.tag)));
    this.#push(this.config, "http_clients", { tag: free, ...(detour === undefined ? {} : { detour }) });
    return free;
  }
}

const DNS_ACTION_FIELDS: ReadonlySet<string> = new Set(["action", "server", "disable_cache", "disable_optimistic_cache", "rewrite_ttl", "client_subnet", "strategy", "timeout", "method", "no_drop", "rcode", "answer", "ns", "extra", "rule_set_ip_cidr_accept_empty"]);

/** Conditions of which one is enough, together with those on addresses. */
const DOMAIN_FIELDS = ["domain", "domain_suffix", "domain_keyword", "domain_regex"];

/**
 * Takes a DNS rule apart that looks at the addresses of an answer. Undefined when it does not, "unclear" when it mixes
 * that with something else.
 */
function addressFilter(rule: Draft): { readonly conditions: Draft; readonly addresses: Draft; readonly options: Draft } | "unclear" | undefined {
  if (rule.type === "logical") {
    return sectionItems(rule, "rules").some(([, item]) => !matchesResponse(item) && addressFilter(item as Draft) !== undefined) ? "unclear" : undefined;
  }
  const sets = asStrings(rule.rule_set);
  const geoSets = rule.rule_set_ip_cidr_match_source === true ? [] : sets.filter((tag) => isGeoIp(tag));
  const names = ADDRESS_FIELDS.filter((name) => isSet(rule[name]));
  if (names.length + geoSets.length === 0) return undefined;
  if (rule.invert === true || (isSet(rule.action) && rule.action !== "route") || !isSet(rule.server)) return "unclear";
  if (DOMAIN_FIELDS.some((name) => isSet(rule[name])) || geoSets.length !== sets.length) return names.length === 0 ? undefined : "unclear";
  const addresses: Draft = Object.fromEntries(names.map((name) => [name, rule[name]]));
  if (geoSets.length > 0) addresses.rule_set = geoSets;
  const entries = Object.entries(rule).filter(([name]) => !Object.hasOwn(addresses, name) && name !== "action" && name !== "type");
  return {
    conditions: Object.fromEntries(entries.filter(([name]) => !DNS_ACTION_FIELDS.has(name))),
    options: Object.fromEntries(entries.filter(([name]) => DNS_ACTION_FIELDS.has(name))),
    addresses
  };
}

/** The rule with rule sets in place of geoip, geosite and source_geoip. The same object when it has none. */
function geoRule(rule: Draft, setFor: (kind: "geoip" | "geosite", code: string) => string): Draft {
  if (rule.type === "logical") {
    if (!Array.isArray(rule.rules)) return rule;
    const rules = (rule.rules as JsonValue[]).map((item) => (isJsonObject(item) ? (geoRule(item as Draft, setFor) as JsonValue) : item));
    return rules.every((item, index) => item === (rule.rules as JsonValue[])[index]) ? rule : { ...rule, rules };
  }
  const [geoip, geosite, source] = [asStrings(rule.geoip), asStrings(rule.geosite), asStrings(rule.source_geoip)];
  if (geoip.length + geosite.length + source.length === 0) return rule;
  const { geoip: _geoip, geosite: _geosite, source_geoip: _source, ...next }: Draft = rule;
  const isPrivate = (code: string): boolean => code.toLowerCase() === "private";
  const sets = [...geosite.map((code) => setFor("geosite", code)), ...geoip.filter((code) => !isPrivate(code)).map((code) => setFor("geoip", code))];
  if (geoip.some(isPrivate)) next.ip_is_private = true;
  if (sets.length > 0) next.rule_set = [...asList(next.rule_set), ...sets];
  if (source.length === 0) return next;

  const sourceSets = source.filter((code) => !isPrivate(code)).map((code) => setFor("geoip", code));
  if (source.some(isPrivate)) next.source_ip_is_private = true;
  if (sourceSets.length === 0) return next;
  if (!isSet(next.rule_set)) return { ...next, rule_set: sourceSets, rule_set_ip_cidr_match_source: true };
  // The option to look at the source counts for all rule sets of a rule, so the source needs a rule of its own.
  const { invert, source_ip_cidr, source_ip_is_private, ...others } = next;
  const actions = Object.keys(others).filter((name) => ACTION_FIELDS.has(name));
  const rest = Object.fromEntries(Object.entries(others).filter(([name]) => !ACTION_FIELDS.has(name)));
  const origin = Object.fromEntries(Object.entries({ source_ip_cidr, source_ip_is_private }).filter(([, value]) => value !== undefined));
  return {
    type: "logical",
    mode: "and",
    rules: [rest, { ...origin, rule_set: sourceSets, rule_set_ip_cidr_match_source: true }] as JsonValue[],
    ...(invert === undefined ? {} : { invert }),
    ...Object.fromEntries(actions.map((name) => [name, others[name]]))
  };
}

/** What a rule does, as far as configs from the time of geoip could say it. The rest are conditions. */
const ACTION_FIELDS: ReadonlySet<string> = new Set(["action", "outbound", "server", "disable_cache", "rewrite_ttl", "client_subnet", "strategy", "method", "no_drop", "override_address", "override_port", "udp_disable_domain_unmapping", "udp_connect", "sniffer", "timeout"]);

type DnsAddress = { readonly type: string; readonly server: string; readonly port?: number; readonly path?: string };

const DNS_PORTS: Readonly<Record<string, number>> = { udp: 53, tcp: 53, tls: 853, quic: 853, https: 443, h3: 443 };

function parseDnsAddress(address: string): DnsAddress | undefined {
  const match = /^(?:(udp|tcp|tls|quic|https|h3|dhcp):\/\/)?(\[[^\]]+\]|[^/:[\]]+|[0-9a-fA-F:.]+)(?::(\d+))?(\/.*)?$/.exec(address);
  if (!match) return undefined;
  const [, scheme = "udp", host = "", port, path] = match;
  if (scheme === "dhcp") return { type: "dhcp", server: host };
  if (path !== undefined && path !== "/" && scheme !== "https" && scheme !== "h3") return undefined;
  const number = port === undefined ? undefined : Number(port);
  return {
    type: scheme,
    server: host.replace(/^\[|\]$/g, ""),
    ...(number === undefined || number === DNS_PORTS[scheme] ? {} : { port: number }),
    ...(path === undefined || path === "/" ? {} : { path })
  };
}

/**
 * Rewrites what sing-box removed or deprecated since version 1.8, so that the config does the same on 1.14. The given
 * object stays as it is. DNS rules that look at the addresses of an answer are left alone: they still work.
 */
export function migrateSingboxConfig(config: SingboxConfig | JsonObject): MigrationResult {
  const migration = new Migration(cloneJson(config) as Draft);
  migration.run();
  return { config: migration.config as unknown as SingboxConfig, changes: migration.changes };
}
