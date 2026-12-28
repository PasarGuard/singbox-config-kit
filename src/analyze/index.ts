import type { SingboxConfig } from "../core/generated-types.js";
import { parseIp } from "../core/ip.js";
import { sortIssues } from "../core/issues.js";
import { asList, asObject, asString, asStrings, joinPointer } from "../core/json.js";
import type { Issue, JsonObject, ValidateOptions } from "../core/types.js";
import { enabledReality, enabledTls, sectionItems } from "../singbox/access.js";
import { DEFAULT_LISTEN } from "../singbox/facts.js";
import { validateSingboxConfig } from "../validate/index.js";
import { isManagedInbound } from "../validate/node.js";
import { Report } from "../validate/report.js";

export { diffConfigs } from "./diff.js";
export { describeConditions, explainConfig, getTypeName } from "./explain.js";
export { getLiveApplyImpact } from "./live-apply.js";
export type { LiveApplyImpact, LiveApplyOptions } from "./live-apply.js";

const MIN_PASSWORD_LENGTH = 8;

/** Whether others than this machine can reach the listener. */
function isPublic(listen: string): boolean {
  const value = listen === "" ? DEFAULT_LISTEN : listen;
  return parseIp(value) !== undefined && !/^(127\.|::1$|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd])/i.test(value);
}

/** Domains and protocols are only known after sniffing, because most programs connect to addresses. */
function needsSniffing(rule: JsonObject): boolean {
  if (rule.type === "logical") return sectionItems(rule, "rules").some(([, item]) => needsSniffing(item));
  return ["protocol", "client", "domain", "domain_suffix", "domain_keyword", "domain_regex"].some((name) => asList(rule[name]).length > 0);
}

function analyzeInbounds(config: JsonObject, managed: (inbound: JsonObject) => boolean, report: Report): void {
  const security = { category: "security" } as const;
  for (const [index, inbound] of sectionItems(config, "inbounds")) {
    const at = (...keys: (string | number)[]) => joinPointer("/inbounds", index, ...keys);
    const type = asString(inbound.type);
    const users = sectionItems(inbound, "users");
    if (["socks", "http", "mixed"].includes(type) && isPublic(asString(inbound.listen))) {
      if (users.length === 0) report.warn({ ...security, code: "SBK_SECURITY_OPEN_PROXY", path: at("users"), message: "Everyone who finds this port can use the proxy.", suggestion: "Add users, or listen on 127.0.0.1." });
      else if (!enabledTls(inbound)) report.warn({ ...security, code: "SBK_SECURITY_PLAIN_LOGIN", path: at("tls"), message: "This proxy sends the login and the traffic without encryption.", suggestion: "Listen on 127.0.0.1, or use an encrypted protocol." });
    }
    for (const [user, item] of users) {
      const password = asString(item.password) || asString(item.auth_str);
      if (password !== "" && password.length < MIN_PASSWORD_LENGTH) report.warn({ ...security, code: "SBK_SECURITY_WEAK_PASSWORD", path: at("users", user, "password"), message: `The password has less than ${MIN_PASSWORD_LENGTH} characters and can be guessed.`, suggestion: "Generate one with generatePassword()." });
    }
    if (type === "vless" && enabledTls(inbound) && asString(asObject(inbound.transport).type) === "" && (managed(inbound) ? asString(inbound.flow) === "" : users.some(([, user]) => asString(user.flow) === ""))) {
      report.warn({ ...security, code: "SBK_SECURITY_TLS_IN_TLS", path: managed(inbound) ? at("flow") : at("users"), message: "VLESS over plain TLS without Vision can be recognized by the TLS inside the TLS.", suggestion: 'Set flow to "xtls-rprx-vision", or use a transport.' });
    }
    if (enabledReality(inbound) && asStrings(asObject(enabledReality(inbound)).short_id).includes("")) {
      report.warn({ ...security, code: "SBK_SECURITY_SHORT_ID", path: at("tls", "reality", "short_id"), message: "The empty short ID lets clients in that know only the public key.", suggestion: "Generate one with generateRealityShortId()." });
    }
  }
}

/** Everything the validator finds, and what is worth a look in a config that works: security, privacy and speed. */
export function analyzeConfig(input: SingboxConfig | JsonObject, options: ValidateOptions = {}): Issue[] {
  const config = input as JsonObject;
  const report = new Report();
  const excluded = new Set(options.excludedInbounds);
  const isServer = sectionItems(config, "inbounds").some(([, inbound]) => isPublic(asString(inbound.listen)) && !["tun", "redirect", "tproxy", "cloudflared"].includes(asString(inbound.type)));
  analyzeInbounds(config, (inbound) => options.target === "pasarguard-node" && isManagedInbound(inbound, excluded), report);

  const route = asObject(config.route);
  const rules = sectionItems(route, "rules");
  // Older configs refuse traffic by sending it to an outbound of type "block".
  const blocks = new Set(sectionItems(config, "outbounds").filter(([, outbound]) => outbound.type === "block").map(([, outbound]) => outbound.tag));
  const refuses = (rule: JsonObject) => rule.action === "reject" || ((rule.action ?? "route") === "route" && blocks.has(rule.outbound));
  if (isServer && !rules.some(([, rule]) => refuses(rule) && (rule.ip_is_private === true || asList(rule.ip_cidr).length > 0))) {
    report.warn({ code: "SBK_SECURITY_PRIVATE_NETWORK", category: "security", path: "/route/rules", message: "Users can reach the private network of the server, such as its local services.", suggestion: 'Add a rule with ip_is_private and the action "reject".' });
  }
  const sniff = rules.findIndex(([, rule]) => rule.action === "sniff");
  const blind = rules.find(([, rule], position) => (sniff < 0 || position < sniff) && rule.action !== "sniff" && needsSniffing(rule));
  if (blind) report.warn({ code: "SBK_ROUTE_SNIFF", path: joinPointer("/route/rules", blind[0]), message: "This rule looks at the domain or the protocol, but nothing sniffs before it. It misses connections to plain addresses.", suggestion: 'Put a rule with the action "sniff" first.' });
  const api = asObject(asObject(config.experimental).clash_api);
  const controller = asString(api.external_controller);
  if (controller !== "" && asString(api.secret) === "" && isPublic(controller.replace(/:\d+$/, "").replace(/^\[|\]$/g, "") || "::")) {
    report.warn({ code: "SBK_SECURITY_OPEN_API", category: "security", path: "/experimental/clash_api/secret", message: "Everyone who finds this port can control sing-box.", suggestion: "Set secret, or listen on 127.0.0.1." });
  }
  const log = asObject(config.log);
  if (log.disabled !== true && ["trace", "debug"].includes(asString(log.level))) {
    report.warn({ code: "SBK_LOG_LEVEL", path: "/log/level", message: `The level ${asString(log.level)} writes several lines for every connection, with its destination.`, suggestion: "Use warn or info." });
  }
  return sortIssues([...validateSingboxConfig(config, options), ...report.issues]);
}
