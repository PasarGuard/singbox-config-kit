import { asList, asObject, asString, joinPointer } from "../core/json.js";
import type { JsonObject } from "../core/types.js";
import { sectionItems } from "../singbox/access.js";
import type { Report } from "./report.js";

const RESPONSE_FIELDS = ["response_rcode", "response_answer", "response_ns", "response_extra"] as const;

/** Conditions on the addresses in an answer. */
export const ADDRESS_FIELDS = ["ip_cidr", "ip_is_private", "ip_accept_any"] as const;

export function matchesResponse(rule: JsonObject): boolean {
  return rule.match_response !== undefined && rule.match_response !== null && rule.match_response !== false && rule.match_response !== "";
}

/** The address conditions a rule has. */
export function addressFields(rule: JsonObject): string[] {
  return ADDRESS_FIELDS.filter((name) => rule[name] === true || (rule[name] !== false && asList(rule[name]).length > 0));
}

function* withNested(rule: JsonObject, path: string): Generator<readonly [JsonObject, string]> {
  yield [rule, path];
  if (rule.type === "logical") for (const [index, item] of sectionItems(rule, "rules")) yield* withNested(item, joinPointer(path, "rules", index));
}

/** Tags of the inline rule sets, and what is in them. Others are only known once sing-box has read them. */
function inlineSets(config: JsonObject): Map<string, JsonObject[]> {
  return new Map(sectionItems(asObject(config.route), "rule_set").filter(([, set]) => (asString(set.type) || "inline") === "inline").map(([, set]) => [asString(set.tag), sectionItems(set, "rules").flatMap(([, rule]) => [...withNested(rule, "")].map(([item]) => item))]));
}

/**
 * The field that makes sing-box 1.14 read all DNS rules the new way, as a pointer. In the new way rules look at answers
 * only after an evaluate rule, and have no strategy.
 */
export function findNewDnsMode(config: JsonObject): string | undefined {
  const sets = inlineSets(config);
  for (const [index, top] of sectionItems(asObject(config.dns), "rules")) {
    for (const [rule, path] of withNested(top, joinPointer("/dns/rules", index))) {
      if (matchesResponse(rule)) return joinPointer(path, "match_response");
      if (rule.action === "evaluate" || rule.action === "respond") return joinPointer(path, "action");
      const field = ["query_type", ...RESPONSE_FIELDS].find((name) => asList(rule[name]).length > 0) ?? ["race", "speculative", "disable_optimistic_cache"].find((name) => rule[name] === true) ?? (Number(rule.ip_version) > 0 ? "ip_version" : undefined);
      if (field !== undefined) return joinPointer(path, field);
      if (asList(rule.rule_set).some((tag) => sets.get(asString(tag))?.some((item) => asList(item.query_type).length > 0))) return joinPointer(path, "rule_set");
    }
  }
  return undefined;
}

/** What the new way of reading DNS rules refuses. Returns whether the rules are read that way. */
export function checkDnsMode(config: JsonObject, report: Report): void {
  const cause = findNewDnsMode(config);
  if (cause === undefined) return;
  const because = `Because of ${cause}, sing-box reads all DNS rules the new way.`;
  const url = "https://sing-box.sagernet.org/migration/#migrate-address-filter-fields-to-response-matching";
  const sets = inlineSets(config);
  const remote = new Map(sectionItems(asObject(config.route), "rule_set").map(([, set]) => [asString(set.tag), `${asString(set.url)} ${asString(set.path)}`]));
  for (const [index, top] of sectionItems(asObject(config.dns), "rules")) {
    for (const [rule, path] of withNested(top, joinPointer("/dns/rules", index))) {
      const at = (name: string) => joinPointer(path, name);
      if (asString(rule.strategy) !== "") report.error({ code: "SBK_DNS_MODE", category: "compatibility", path: at("strategy"), message: `${because} Then a rule cannot have a strategy.`, suggestion: 'Use dns.strategy, or a rule with query_type "AAAA" (or "A") and the action predefined.', url });
      if (rule.rule_set_ip_cidr_accept_empty === true) report.error({ code: "SBK_DNS_MODE", category: "compatibility", path: at("rule_set_ip_cidr_accept_empty"), message: `${because} Then this option does not exist.`, suggestion: "Use an evaluate rule and match_response.", url });
      if (matchesResponse(rule)) continue;
      for (const name of [...addressFields(rule), ...RESPONSE_FIELDS.filter((field) => asList(rule[field]).length > 0)]) {
        report.error({ code: "SBK_DNS_MODE", category: "compatibility", path: at(name), message: `${because} Then ${name} needs match_response.`, suggestion: "Put an evaluate rule before this one, and set match_response here.", url });
      }
      for (const item of asList(rule.rule_set)) {
        const tag = asString(item);
        const rules = sets.get(tag);
        const hasOnlyAddresses = rules?.length ? rules.every((entry) => asList(entry.ip_cidr).length > 0 && Object.keys(entry).every((name) => name === "ip_cidr" || name === "invert" || name === "type")) : false;
        if (hasOnlyAddresses) report.error({ code: "SBK_DNS_MODE", category: "compatibility", path: at("rule_set"), message: `${because} Then the rule set "${tag}", which only has addresses, needs match_response.`, suggestion: "Put an evaluate rule before this one, and set match_response here.", url });
        else if (rules === undefined && isGeoIp(tag, remote.get(tag))) report.warn({ code: "SBK_DNS_MODE", category: "compatibility", path: at("rule_set"), message: `${because} If the rule set "${tag}" only has addresses, sing-box will not start.`, suggestion: "Put an evaluate rule before this one, and set match_response here.", url });
      }
    }
  }
}

/** Whether a rule set is one with addresses only, by its name. */
export function isGeoIp(tag: string, source = ""): boolean {
  return /geoip/i.test(`${tag} ${source}`);
}
