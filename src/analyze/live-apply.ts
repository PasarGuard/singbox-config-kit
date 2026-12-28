import type { SingboxConfig } from "../core/generated-types.js";
import { asList, asObject, asString, asStrings, isJsonObject, sameJson } from "../core/json.js";
import type { JsonObject, JsonValue } from "../core/types.js";
import { getExcludedInbounds, nodeInboundTypes } from "../pasarguard/users.js";
import { sectionItems } from "../singbox/access.js";

export type LiveApplyImpact = {
  /** `none`: nothing to do. `live`: sing-box keeps running. `restart`: it starts anew and everybody is disconnected. */
  readonly mode: "none" | "live" | "restart";
  /** Tags of the inbounds whose users lose their connections. */
  readonly disconnects: readonly string[];
  /** Why a restart is needed. Empty in the other modes. */
  readonly reasons: readonly string[];
};

export type LiveApplyOptions = {
  readonly excludedInbounds?: readonly string[];
  /** The excluded inbounds of the config that runs now, when they differ. */
  readonly previousExcludedInbounds?: readonly string[];
};

const FULL_ROUTER_INBOUNDS = new Set(["tun", "redirect", "tproxy", "cloudflared"]);
const NODE_ENDPOINTS = ["wireguard", "openvpn-server"];
const FULL_ROUTER_SECTIONS = ["endpoints", "services", "experimental", "network_namespaces", "certificate_providers"];

function without(object: JsonObject, names: readonly string[]): JsonObject {
  return Object.fromEntries(Object.entries(object).filter(([name]) => !names.includes(name)));
}

/** Everything that is not outbounds, rules or the final outbound. */
function fixedPart(config: JsonObject): JsonObject {
  return { ...without(config, ["outbounds"]), route: without(asObject(config.route), ["rules", "final"]) };
}

function isUsed(value: JsonValue | undefined): boolean {
  return Array.isArray(value) ? value.length > 0 : isJsonObject(value);
}

/** Why node-pro cannot change outbounds and rules of this config while it runs. */
function routingObstacles(config: JsonObject): string[] {
  const obstacles = FULL_ROUTER_SECTIONS.filter((section) => isUsed(config[section])).map((section) => `The config has ${section}, so changes of outbounds and rules need a restart.`);
  for (const [, inbound] of sectionItems(config, "inbounds")) if (FULL_ROUTER_INBOUNDS.has(asString(inbound.type))) obstacles.push(`The ${asString(inbound.type)} inbound "${asString(inbound.tag)}" uses the router directly, so changes of outbounds and rules need a restart.`);
  if (asList(asObject(config.route).rule_set).length > 0) obstacles.push("The config has rule sets, so changes of outbounds and rules need a restart.");
  return obstacles;
}

/** Tags that something in the config names as an outbound. */
function outboundReferences(value: JsonValue | undefined, found = new Set<string>()): Set<string> {
  if (Array.isArray(value)) for (const item of value as readonly JsonValue[]) outboundReferences(item, found);
  if (!isJsonObject(value)) return found;
  for (const [name, item] of Object.entries(value)) {
    if ((name === "detour" || name === "outbound" || name === "final") && typeof item === "string") found.add(item);
    if (name === "outbounds") for (const tag of asStrings(item)) found.add(tag);
    outboundReferences(item, found);
  }
  return found;
}

type Listeners = { readonly independent: ReadonlyMap<string, JsonObject>; readonly fixed: readonly JsonObject[] };

/** Splits the inbounds in those node-pro opens and closes one by one, and those that belong to the running sing-box. */
function listeners(config: JsonObject, excluded: ReadonlySet<string>): Listeners {
  const independent = new Map<string, JsonObject>();
  const fixed: JsonObject[] = [];
  const tied = isUsed(config.services) || isUsed(config.experimental);
  const references = outboundReferences(config);
  for (const [section, types] of [["inbounds", nodeInboundTypes], ["endpoints", NODE_ENDPOINTS]] as readonly (readonly [string, readonly string[]])[]) {
    for (const [, item] of sectionItems(config, section)) {
      const tag = asString(item.tag);
      if (!tied && types.includes(asString(item.type)) && !excluded.has(tag) && !references.has(tag)) independent.set(tag, item);
      else fixed.push(item);
    }
  }
  return { independent, fixed };
}

function changedSections(before: JsonObject, after: JsonObject): string[] {
  return [...new Set([...Object.keys(before), ...Object.keys(after)])].filter((name) => !sameJson(before[name], after[name]));
}

/** What saving `after` does to the users of a node that runs `before`. */
export function getLiveApplyImpact(before: SingboxConfig | JsonObject, after: SingboxConfig | JsonObject, options: LiveApplyOptions = {}): LiveApplyImpact {
  const [old, next] = [before as JsonObject, after as JsonObject];
  const newExcluded = getExcludedInbounds(next, options.excludedInbounds);
  const oldExcluded = getExcludedInbounds(old, options.previousExcludedInbounds ?? options.excludedInbounds);
  const sameExcluded = sameJson(oldExcluded, newExcluded);
  if (sameExcluded && sameJson(old, next)) return { mode: "none", disconnects: [], reasons: [] };

  const restart = (reasons: string[]): LiveApplyImpact => ({
    mode: "restart",
    disconnects: ["inbounds", "endpoints"].flatMap((section) => sectionItems(old, section).map(([, item]) => asString(item.tag))),
    reasons
  });
  const [oldFixed, newFixed] = [fixedPart(old), fixedPart(next)];
  const sections = changedSections(without(oldFixed, ["inbounds", "endpoints", "route"]), without(newFixed, ["inbounds", "endpoints", "route"]));
  const routeFields = changedSections(asObject(oldFixed.route), asObject(newFixed.route)).map((name) => `route.${name}`);
  if (sections.length + routeFields.length > 0) return restart([...sections, ...routeFields].map((name) => `${name} changed.`));
  if (!sameExcluded) return restart(["Other inbounds get their users from the panel than before."]);

  const routingChanged = !sameJson(old.outbounds, next.outbounds) || !sameJson(asObject(old.route).rules, asObject(next.route).rules) || !sameJson(asObject(old.route).final, asObject(next.route).final);
  const listenersChanged = !sameJson(old.inbounds, next.inbounds) || !sameJson(old.endpoints, next.endpoints);
  const reasons = routingChanged ? routingObstacles(old) : [];
  const disconnects: string[] = [];
  if (listenersChanged) {
    const [left, right] = [listeners(old, new Set(oldExcluded)), listeners(next, new Set(newExcluded))];
    if (!sameJson(left.fixed, right.fixed)) reasons.push("An inbound or endpoint changed that node-pro cannot open and close by itself.");
    for (const [tag, item] of left.independent) if (!sameJson(item, right.independent.get(tag))) disconnects.push(tag);
  }
  return reasons.length > 0 ? restart(reasons) : { mode: "live", disconnects, reasons: [] };
}
