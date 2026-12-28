import { asList, asObject, asString, asStrings, joinPointer } from "../core/json.js";
import type { JsonObject } from "../core/types.js";
import { sectionItems } from "../singbox/access.js";
import type { TagKind } from "../singbox/schema-types.js";
import { closestName, type TagReference } from "../singbox/validator.js";
import type { ValidationContext } from "./report.js";

const KIND_NAMES: Readonly<Record<TagKind, string>> = {
  inbound: "inbound",
  outbound: "outbound",
  dns_server: "DNS server",
  rule_set: "rule set",
  http_client: "HTTP client",
  certificate_provider: "certificate provider",
  network_namespace: "network namespace"
};

export type TagIndex = Readonly<Record<TagKind, ReadonlySet<string>>>;

function tagsOf(items: readonly (readonly [number, JsonObject])[], fallbackToIndex: boolean): string[] {
  // sing-box names an entry without a tag after its place in the list.
  return items.map(([index, item]) => asString(item.tag) || (fallbackToIndex ? String(index) : "")).filter((tag) => tag !== "");
}

export function collectTags(config: JsonObject): TagIndex {
  const endpoints = tagsOf(sectionItems(config, "endpoints"), true);
  const dns = config.dns;
  const route = config.route;
  const inside = (parent: unknown, section: string) => sectionItems((parent ?? {}) as JsonObject, section);
  return {
    inbound: new Set([...tagsOf(sectionItems(config, "inbounds"), true), ...endpoints]),
    outbound: new Set([...tagsOf(sectionItems(config, "outbounds"), true), ...endpoints]),
    dns_server: new Set(tagsOf(inside(dns, "servers"), true)),
    rule_set: new Set(inside(route, "rule_set").flatMap(([, item]) => asStrings(item.tag))),
    http_client: new Set(tagsOf(sectionItems(config, "http_clients"), false)),
    certificate_provider: new Set(tagsOf(sectionItems(config, "certificate_providers"), true)),
    network_namespace: new Set(tagsOf(sectionItems(config, "network_namespaces"), false))
  };
}

/** References sing-box ignores when the tag does not exist. */
function isIgnoredByBinary(reference: TagReference): boolean {
  if (reference.kind === "inbound") return true;
  // A path or the name of an existing namespace is allowed too.
  return reference.kind === "network_namespace";
}

function consequence(reference: TagReference): string {
  if (reference.kind === "inbound") return /\/detour$/.test(reference.path) ? " Its connections would be dropped." : " The rule would never match.";
  return "";
}

export function checkReferences({ config, report }: ValidationContext, references: readonly TagReference[], tags: TagIndex): void {
  const route = asObject(config.route);
  const more: TagReference[] = [];
  // The schema does not mark this one.
  if (asString(route.default_http_client) !== "" && !references.some((item) => item.path === "/route/default_http_client")) {
    more.push({ kind: "http_client", path: "/route/default_http_client", tag: asString(route.default_http_client) });
  }
  for (const reference of [...references, ...more]) {
    const known = tags[reference.kind];
    if (known.has(reference.tag)) continue;
    // Without any outbound sing-box adds this one, but looks for route.final before it does.
    if (reference.kind === "outbound" && reference.tag === "direct" && known.size === 0 && reference.path !== "/route/final") continue;
    // The same goes for DNS servers, which only the rules look for later.
    if (reference.kind === "dns_server" && reference.tag === "local" && known.size === 0 && reference.path.startsWith("/dns/rules/")) continue;
    if (reference.kind === "network_namespace") {
      if (reference.tag.includes("/") || known.size === 0) continue;
    }
    const name = KIND_NAMES[reference.kind];
    const close = closestName(reference.tag, known);
    const finding = {
      code: "SBK_REFERENCE_MISSING",
      category: "reference",
      path: reference.path,
      message: `There is no ${name} with the tag "${reference.tag}".${consequence(reference)}`,
      suggestion: close !== undefined ? `Did you mean "${close}"?` : `Add the ${name} or use one of the existing tags.`
    } as const;
    if (isIgnoredByBinary(reference)) report.warn(finding);
    else report.error(finding);
  }
  if (asString(route.final) === "" && sectionItems(config, "outbounds").length === 0 && tags.outbound.has("direct")) {
    const index = sectionItems(config, "endpoints").find(([, item]) => item.tag === "direct")?.[0] ?? 0;
    report.error({ code: "SBK_TAG_DIRECT", category: "reference", path: joinPointer("/endpoints", index, "tag"), message: 'Without outbounds sing-box adds one with the tag "direct", and crashes when an endpoint has that tag.', suggestion: "Rename the endpoint, or add an outbound." });
  }
  checkSsmServers(config, report);
  checkDuplicates(config, report);
  checkOutboundCycles(config, report);
}

/** `servers` of the SSM API leads from a path to the tag of a Shadowsocks inbound, which the schema does not say. */
function checkSsmServers(config: JsonObject, report: ValidationContext["report"]): void {
  for (const [index, service] of sectionItems(config, "services")) {
    if (service.type !== "ssm-api") continue;
    const servers = Object.entries(asObject(service.servers));
    if (servers.length === 0) report.error({ code: "SBK_SSM_SERVERS", path: joinPointer("/services", index, "servers"), message: "The SSM API needs at least one Shadowsocks inbound to manage." });
    for (const [name, value] of servers) {
      const tag = asString(value);
      const path = joinPointer("/services", index, "servers", name);
      const inbound = sectionItems(config, "inbounds").find(([position, item]) => (asString(item.tag) || String(position)) === tag)?.[1];
      if (!inbound) report.error({ code: "SBK_REFERENCE_MISSING", category: "reference", path, message: `There is no inbound with the tag "${tag}".`, suggestion: "Use the tag of a Shadowsocks inbound with managed set to true." });
      else if (inbound.type !== "shadowsocks" || (inbound.managed !== true && asList(inbound.users).length === 0)) {
        report.error({ code: "SBK_SSM_SERVERS", path, message: `The SSM API cannot manage the inbound "${tag}".`, suggestion: "Use a Shadowsocks inbound with managed set to true." });
      }
    }
  }
}

function checkDuplicates(config: JsonObject, report: ValidationContext["report"]): void {
  const check = (label: string, lists: readonly { readonly base: string; readonly items: readonly (readonly [number, JsonObject])[] }[], fallbackToIndex: boolean): void => {
    const first = new Map<string, string>();
    for (const { base, items } of lists) {
      for (const [index, item] of items) {
        const own = asStrings(item.tag);
        for (const tag of own.length > 0 && own[0] !== "" ? own : fallbackToIndex ? [String(index)] : []) {
          const path = joinPointer(base, index, ...(own.length > 0 ? ["tag"] : []));
          const before = first.get(tag);
          if (before === undefined) first.set(tag, path);
          else {
            report.error({ code: "SBK_TAG_DUPLICATE", category: "reference", path, message: `The tag "${tag}" is already used by the ${label} at ${before}.`, suggestion: "Give each one its own tag." });
          }
        }
      }
    }
  };
  const list = (base: string, parent: unknown, section: string) => ({ base, items: sectionItems((parent ?? {}) as JsonObject, section) });
  check("inbound", [list("/inbounds", config, "inbounds"), list("/endpoints", config, "endpoints")], true);
  check("outbound", [list("/outbounds", config, "outbounds"), list("/endpoints", config, "endpoints")], true);
  check("DNS server", [list("/dns/servers", config.dns, "servers")], true);
  check("rule set", [list("/route/rule_set", config.route, "rule_set")], false);
  check("HTTP client", [list("/http_clients", config, "http_clients")], false);
  check("certificate provider", [list("/certificate_providers", config, "certificate_providers")], true);
  for (const [index, item] of sectionItems(config, "network_namespaces")) {
    if (asString(item.tag) === "") report.error({ code: "SBK_TAG_MISSING", category: "reference", path: joinPointer("/network_namespaces", index, "tag"), message: "A network namespace needs a tag." });
  }
  check("network namespace", [list("/network_namespaces", config, "network_namespaces")], false);
  check("service", [list("/services", config, "services")], true);
}

/** An outbound may not need itself, by `detour` or as a member of a group. */
function checkOutboundCycles(config: JsonObject, report: ValidationContext["report"]): void {
  const edges = new Map<string, { readonly path: string; readonly next: readonly string[] }>();
  for (const section of ["outbounds", "endpoints"]) {
    for (const [index, item] of sectionItems(config, section)) {
      const group = item.type === "selector" || item.type === "urltest";
      edges.set(asString(item.tag) || String(index), {
        path: joinPointer("", section, index, group ? "outbounds" : "detour"),
        next: group ? asStrings(item.outbounds) : asStrings(item.detour)
      });
    }
  }
  const done = new Set<string>();
  const visit = (tag: string, trail: readonly string[]): void => {
    const start = trail.indexOf(tag);
    if (start >= 0) {
      report.error({
        code: "SBK_OUTBOUND_CYCLE",
        category: "reference",
        path: edges.get(tag)?.path ?? "/outbounds",
        message: `These outbounds depend on each other: ${[...trail.slice(start), tag].join(" → ")}.`,
        suggestion: "Remove one of the links."
      });
      return;
    }
    if (done.has(tag)) return;
    for (const next of edges.get(tag)?.next ?? []) visit(next, [...trail, tag]);
    done.add(tag);
  };
  for (const tag of edges.keys()) visit(tag, []);
}
