import { base64ToBytes } from "../core/base64.js";
import { asList, asObject, asString, asStrings, joinPointer } from "../core/json.js";
import type { JsonObject } from "../core/types.js";
import { isManagedInboundType, nodeInboundTypes } from "../pasarguard/users.js";
import { enabledReality, enabledTls, sectionItems } from "../singbox/access.js";
import { isShadowsocks2022, SHADOWSOCKS_2022_KEY_SIZES, VISION_FLOW } from "../singbox/facts.js";
import { isMultiUserMethod } from "./protocol.js";
import type { ValidationContext } from "./report.js";

const EARLY_DATA_HEADER = "Sec-WebSocket-Protocol";
const PANEL_TRANSPORTS = ["ws", "httpupgrade", "grpc", "http"];
const RESTART_INBOUNDS = new Set(["tun", "redirect", "tproxy", "cloudflared"]);

/** Whether the panel adds the users of this inbound. */
export function isManagedInbound(inbound: JsonObject, excluded: ReadonlySet<string>): boolean {
  return isManagedInboundType(asString(inbound.type)) && !excluded.has(asString(inbound.tag));
}

/** What node-pro and the panel need on top of sing-box. Everything here is refused when a core is saved or started. */
export function checkNode({ config, report, excludedInbounds }: ValidationContext): void {
  const inbounds = sectionItems(config, "inbounds");
  const endpoints = sectionItems(config, "endpoints");
  const node = { category: "node" } as const;
  if (inbounds.length + endpoints.length === 0) report.error({ ...node, code: "SBK_NODE_NO_INBOUNDS", path: "/inbounds", message: "A core needs an inbound." });

  for (const [section, items] of [["inbounds", inbounds], ["endpoints", endpoints]] as const) {
    for (const [index, item] of items) {
      const path = joinPointer("", section, index, "tag");
      const tag = asString(item.tag);
      if (tag.trim() === "") report.error({ ...node, code: "SBK_NODE_TAG", path, message: "PasarGuard needs a tag on every inbound and endpoint." });
      else if (tag.includes(",") || tag.includes("<=>")) report.error({ ...node, code: "SBK_NODE_TAG", path, message: 'The tag must not contain "," or "<=>".' });
    }
  }

  for (const [index, inbound] of inbounds) {
    const path = joinPointer("/inbounds", index);
    if (isManagedInbound(inbound, excludedInbounds)) checkManaged(inbound, path, report);
    else if (inbound.flow !== undefined && inbound.flow !== null && inbound.type === "vless") {
      report.error({ ...node, code: "SBK_NODE_FLOW", path: joinPointer(path, "flow"), message: "node-pro reads flow only on inbounds that get their users from the panel.", suggestion: "Set flow on each user." });
    } else if ((nodeInboundTypes as readonly string[]).includes(asString(inbound.type)) && asList(inbound.users).length === 0 && inbound.managed !== true) {
      report.warn({ ...node, code: "SBK_NODE_UNMANAGED", path, message: "The panel does not add users to this inbound, and it has none.", suggestion: isManagedInboundType(asString(inbound.type)) ? "Add users here, or stop excluding the inbound." : "Add users here." });
    }
    if (RESTART_INBOUNDS.has(asString(inbound.type))) {
      report.warn({ ...node, code: "SBK_NODE_RESTART", path: joinPointer(path, "type"), message: `With a ${asString(inbound.type)} inbound every change of outbounds or rules restarts sing-box and disconnects all users.` });
    }
  }
}

function checkManaged(inbound: JsonObject, path: string, report: ValidationContext["report"]): void {
  const type = asString(inbound.type);
  const node = { category: "node" } as const;
  const at = (...keys: (string | number)[]) => joinPointer(path, ...keys);
  if (asList(inbound.users).length > 0) {
    report.error({ ...node, code: "SBK_NODE_USERS", path: at("users"), message: "The users of this inbound come from the panel.", suggestion: "Remove users, or exclude the inbound from the core." });
  }
  const port = inbound.listen_port;
  if (typeof port !== "number" || port < 1 || port > 65535) report.error({ ...node, code: "SBK_NODE_PORT", path: at("listen_port"), message: "PasarGuard needs a listen_port between 1 and 65535." });

  const tls = enabledTls(inbound);
  if (!tls && (type === "anytls" || type === "naive")) report.error({ ...node, code: "SBK_TLS_REQUIRED", path: at("tls"), message: `PasarGuard needs TLS for ${type}.`, suggestion: "Turn TLS on." });
  if (enabledReality(inbound) && asStrings(asObject(inbound.tls).server_name).every((name) => name === "")) {
    report.error({ ...node, code: "SBK_NODE_REALITY_NAME", path: at("tls", "server_name"), message: "PasarGuard needs server_name for REALITY, because clients get it from there." });
  }

  const transport = asObject(inbound.transport);
  const kind = asString(transport.type);
  if (kind !== "" && !PANEL_TRANSPORTS.includes(kind)) {
    report.error({ ...node, code: "SBK_NODE_TRANSPORT", path: at("transport", "type"), message: `The panel cannot make subscriptions for the transport ${kind}.`, suggestion: "Use ws or grpc, or exclude the inbound." });
  } else if (kind === "ws" && Number(transport.max_early_data) > 0 && transport.early_data_header_name !== EARLY_DATA_HEADER) {
    report.error({ ...node, code: "SBK_NODE_EARLY_DATA", path: at("transport", "early_data_header_name"), message: `max_early_data needs early_data_header_name "${EARLY_DATA_HEADER}".` });
  } else if (kind === "httpupgrade" || kind === "http") {
    report.warn({ ...node, code: "SBK_NODE_XRAY_CLIENTS", path: at("transport", "type"), message: `Current Xray clients cannot connect to sing-box over ${kind}.`, suggestion: "Use ws or grpc when your users have Xray apps." });
  }

  if (type === "vless") {
    const flow = asString(inbound.flow);
    if (flow !== "" && flow !== VISION_FLOW) report.error({ ...node, code: "SBK_NODE_FLOW", path: at("flow"), message: `flow must be "${VISION_FLOW}" or empty.` });
    else if (flow !== "" && (!tls || (inbound.transport !== undefined && inbound.transport !== null))) report.error({ ...node, code: "SBK_NODE_FLOW", path: at("flow"), message: "flow needs TLS or REALITY, and no transport." });
  }
  if (type === "shadowsocks") {
    const method = asString(inbound.method);
    if (isMultiUserMethod(method) && isShadowsocks2022(method) && base64ToBytes(asString(inbound.password))?.length !== SHADOWSOCKS_2022_KEY_SIZES[method]) {
      report.error({ ...node, code: "SBK_SS2022_KEY", path: at("password"), message: `PasarGuard needs a key of exactly ${SHADOWSOCKS_2022_KEY_SIZES[method]} bytes in base64.`, suggestion: `Generate one with generateShadowsocksPassword("${method}").` });
    }
  }
  if (type === "hysteria2" && asString(asObject(inbound.obfs).type) !== "" && asObject(inbound.obfs).type !== "salamander") {
    report.error({ ...node, code: "SBK_NODE_OBFS", path: at("obfs", "type"), message: "The panel supports the obfuscation salamander only." });
  }
}
