import { hasErrors, makeIssue, sortIssues } from "../core/issues.js";
import { asString, getAtPointer, isJsonObject } from "../core/json.js";
import type { SingboxConfig } from "../core/generated-types.js";
import type { Issue, JsonObject, JsonValue, SingboxInbound, SingboxOutbound, ValidateOptions } from "../core/types.js";
import { isManagedInboundType } from "../pasarguard/users.js";
import { sectionItems } from "../singbox/access.js";
import { explainLegacy } from "../singbox/legacy.js";
import { getSingboxJsonSchema, resolveSingboxRelease } from "../singbox/release.js";
import { validatorFor, type SchemaCheck } from "../singbox/validator.js";
import { checkDeprecations } from "./deprecations.js";
import { checkNode, isManagedInbound } from "./node.js";
import { checkPlatform } from "./platform.js";
import { checkPorts } from "./ports.js";
import { checkInbound, checkOutbound, checkProtocols } from "./protocol.js";
import { checkReferences, collectTags } from "./references.js";
import { Report, type ValidationContext } from "./report.js";
import { checkRouteRule, checkRules } from "./rules.js";

export { findDeprecations, isRefused, knownDeprecationIds } from "./deprecations.js";
export { isUuid } from "./protocol.js";
export { checkGoRegex } from "./rules.js";

/** What sing-box or node-pro accepts on top of the schema: an empty transport, and node-pro's `flow` on VLESS inbounds. */
function withoutExtras(config: JsonObject, target: ValidateOptions["target"]): JsonObject {
  const map = (section: string, change: (item: JsonObject) => JsonObject): JsonObject => {
    const items = config[section];
    return Array.isArray(items) ? { [section]: (items as readonly JsonValue[]).map((item) => (isJsonObject(item) ? change(withoutEmptyTransport(item)) : item)) } : {};
  };
  return { ...config, ...map("inbounds", target === "pasarguard-node" ? withoutFlow : (item) => item), ...map("outbounds", (item) => item) };
}

function withoutEmptyTransport(item: JsonObject): JsonObject {
  const transport = item.transport;
  if (!isJsonObject(transport) || Object.entries(transport).some(([name, value]) => name !== "type" || (value !== "" && value !== null && value !== undefined))) return item;
  return Object.fromEntries(Object.entries(item).filter(([name]) => name !== "transport"));
}

function withoutFlow(inbound: JsonObject): JsonObject {
  if (inbound.type !== "vless" || typeof inbound.flow !== "string") return inbound;
  return Object.fromEntries(Object.entries(inbound).filter(([name]) => name !== "flow"));
}

/** Whether Go sees nothing but zero values. */
function isUnset(value: JsonValue | undefined): boolean {
  if (typeof value === "object" && value !== null) return Object.values(value).every((item) => isUnset(item as JsonValue));
  return !value;
}

/** Conditions that sing-box compares as text, without looking at the list of known values. */
const LOOSE_CONDITIONS = /^\/(route|dns)\/rules\/.*\/(protocol|network|client)(\/\d+)?$/;

function schemaIssues(check: SchemaCheck, config: JsonObject, target: ValidateOptions["target"]): Issue[] {
  return check.issues.map((issue) => {
    if (issue.code === "SBK_SCHEMA_UNKNOWN_FIELD" && target !== "pasarguard-node" && /^\/inbounds\/\d+\/flow$/.test(issue.path)) {
      return { ...issue, suggestion: "Only node-pro reads flow here. In plain sing-box set it on each user." };
    }
    if (issue.code === "SBK_SCHEMA_VALUE" && LOOSE_CONDITIONS.test(issue.path)) {
      return { ...issue, code: "SBK_RULE_VALUE", severity: "warning" as const, message: `${issue.message} A rule with another value never matches.` };
    }
    const value = getAtPointer(config, issue.path);
    return explainLegacy(issue, isUnset(value));
  });
}

/**
 * Checks a config the way sing-box does, and beyond: an error is what sing-box refuses when it checks or starts the
 * config, a warning is what it accepts but does not work, is unsafe or will be removed.
 */
export function validateSingboxConfig(input: SingboxConfig | JsonValue, options: ValidateOptions = {}): Issue[] {
  const { release, issue } = resolveSingboxRelease(options);
  const target = options.target ?? "sing-box";
  const issues: Issue[] = issue ? [issue] : [];
  const value = input as JsonValue;
  if (!isJsonObject(value)) {
    return [...issues, makeIssue({ code: "SBK_SCHEMA_TYPE", severity: "error", category: "schema", path: "/", message: "A sing-box config is a JSON object." })];
  }

  const schema = validatorFor(getSingboxJsonSchema({ version: release.version }));
  const check = schema.check(withoutExtras(value, target));
  const formal = schemaIssues(check, value, target);

  const report = new Report();
  const context: ValidationContext = { config: value, target, release, excludedInbounds: new Set(options.excludedInbounds), report };
  checkReferences(context, check.references, collectTags(value));
  checkProtocols(context, (inbound) => target === "pasarguard-node" && isManagedInbound(inbound, context.excludedInbounds));
  checkPlatform(context);
  checkPorts(context);
  checkRules(context);
  checkDeprecations(context);
  if (target === "pasarguard-node") checkNode(context);
  const exact = new Set(report.issues.filter((item) => item.code === "SBK_DEPRECATED").map((item) => item.path));
  return sortIssues([...issues, ...formal.filter((item) => item.code !== "SBK_DEPRECATED" || !exact.has(item.path)), ...withoutRepeats(report.issues, check.issues)]);
}

/** Drops a finding about a value whose form is already wrong. */
function withoutRepeats(findings: readonly Issue[], schema: readonly Issue[]): Issue[] {
  const wrong = new Set(schema.filter((issue) => issue.code !== "SBK_SCHEMA_UNKNOWN_FIELD").map((issue) => issue.path));
  return findings.filter((finding) => !wrong.has(finding.path));
}

export function isValidSingboxConfig(config: SingboxConfig | JsonValue, options: ValidateOptions = {}): boolean {
  return !hasErrors(validateSingboxConfig(config, options));
}

export type DraftOptions = ValidateOptions & {
  /** The config the draft goes into. With it, tags and ports are checked too. */
  readonly config?: SingboxConfig | JsonObject;
  /** Where the draft replaces an entry. It is added at the end when left out. */
  readonly index?: number;
};

type Section = "inbounds" | "outbounds" | "endpoints";

function validateInContext(section: Section, draft: JsonValue, options: DraftOptions): Issue[] {
  const config = (options.config ?? {}) as JsonObject;
  const items = Array.isArray(config[section]) ? [...(config[section] as readonly JsonValue[])] : [];
  const index = options.index ?? items.length;
  items[index] = draft;
  const prefix = `/${section}/${index}`;
  return validateSingboxConfig({ ...config, [section]: items }, options)
    .filter((issue) => issue.path === prefix || issue.path.startsWith(`${prefix}/`))
    .map((issue) => ({ ...issue, path: issue.path.slice(prefix.length) || "/" }));
}

function validateAlone(definition: string, draft: JsonValue, options: ValidateOptions, visit: (item: JsonObject, report: Report) => void): Issue[] {
  const check = validatorFor(getSingboxJsonSchema(options)).checkDefinition(definition, draft);
  const report = new Report();
  if (isJsonObject(draft)) visit(draft, report);
  return sortIssues([...check.issues, ...withoutRepeats(report.issues, check.issues)]);
}

/** Checks one inbound, for a form. Paths start at the inbound. */
export function validateInboundDraft(inbound: SingboxInbound | JsonValue, options: DraftOptions = {}): Issue[] {
  const draft = inbound as JsonValue;
  if (options.config) return validateInContext("inbounds", draft, options);
  const managed = options.target === "pasarguard-node" && isJsonObject(draft) && isManagedInboundType(asString(draft.type));
  const plain = managed && isJsonObject(draft) ? withoutFlow(draft) : draft;
  const issues = validateAlone("Inbound", plain, options, (item, report) => {
    checkInbound(item, "", report, managed);
    if (options.target === "pasarguard-node") {
      const release = resolveSingboxRelease(options).release;
      const node = new Report();
      checkNode({ config: { inbounds: [draft] }, target: "pasarguard-node", release, excludedInbounds: new Set(options.excludedInbounds), report: node });
      report.issues.push(...node.issues.map((issue) => ({ ...issue, path: issue.path.replace(/^\/inbounds\/0/, "") || "/" })));
    }
  });
  return sortIssues(issues);
}

/** Checks one outbound, for a form. Paths start at the outbound. */
export function validateOutboundDraft(outbound: SingboxOutbound | JsonValue, options: DraftOptions = {}): Issue[] {
  if (options.config) return validateInContext("outbounds", outbound as JsonValue, options);
  return validateAlone("Outbound", outbound as JsonValue, options, (item, report) => checkOutbound(item, "", report));
}

/** Checks one route rule, for a form. With `config`, the tags it names are checked too. */
export function validateRouteRuleDraft(rule: JsonValue, options: DraftOptions = {}): Issue[] {
  const issues = validateAlone("Rule", rule, options, (item, report) => checkRouteRule(item, "", report));
  if (!options.config) return issues;
  const report = new Report();
  const config = options.config as JsonObject;
  const { references } = validatorFor(getSingboxJsonSchema(options)).checkDefinition("Rule", rule);
  const release = resolveSingboxRelease(options).release;
  checkReferences({ config: { outbounds: [] }, target: options.target ?? "sing-box", release, excludedInbounds: new Set(), report }, references, collectTags(config));
  return sortIssues([...issues, ...report.issues]);
}

/** Tags of a section, such as for a select field. */
export function listTags(config: SingboxConfig | JsonObject, section: "inbounds" | "outbounds" | "endpoints"): string[] {
  return sectionItems(config as JsonObject, section).map(([, item]) => asString(item.tag)).filter((tag) => tag !== "");
}
