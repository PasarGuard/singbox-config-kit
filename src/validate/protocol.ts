import { base64ToBytes } from "../core/base64.js";
import { parseDuration } from "../core/duration.js";
import { parseIp } from "../core/ip.js";
import { asList, asObject, asString, asStrings, isJsonObject, joinPointer } from "../core/json.js";
import type { JsonObject, JsonValue } from "../core/types.js";
import { enabledReality, enabledTls, sectionItems } from "../singbox/access.js";
import { isShadowsocks2022, SHADOWSOCKS_2022_KEY_SIZES, SHADOWSOCKS_AEAD_METHODS, SHADOWSOCKS_SINGLE_USER_2022, TLS_EXPECTED_TYPES, TLS_REQUIRED_TYPES, VISION_FLOW } from "../singbox/facts.js";
import type { Report, ValidationContext } from "./report.js";
import { checkInboundTls, checkOutboundTls } from "./tls.js";

const UUID = /^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$/i;

export function isUuid(value: string): boolean {
  return UUID.test(value);
}

function users(item: JsonObject): (readonly [number, JsonObject])[] {
  return sectionItems(item, "users");
}

export function checkInbound(inbound: JsonObject, path: string, report: Report, managed: boolean): void {
  const type = asString(inbound.type);
  const tls = enabledTls(inbound);
  if (tls) checkInboundTls(tls, joinPointer(path, "tls"), report);
  checkTlsPresence(inbound, path, "inbound", report);
  if (enabledReality(inbound)) checkRealityCarrier(inbound, path, report);
  checkTransport(inbound, path, report);
  checkObfs(inbound, path, report);
  checkBrutal(inbound, path, report);

  switch (type) {
    case "vless":
      for (const [index, user] of users(inbound)) {
        const at = joinPointer(path, "users", index);
        checkUuidWarning(asString(user.uuid), joinPointer(at, "uuid"), report);
        checkFlow(inbound, asString(user.flow), joinPointer(at, "flow"), report);
      }
      break;
    case "vmess":
      for (const [index, user] of users(inbound)) {
        checkUuidWarning(asString(user.uuid), joinPointer(path, "users", index, "uuid"), report);
        if (Number(user.alterId) > 0) report.warn({ code: "SBK_VMESS_ALTER_ID", path: joinPointer(path, "users", index, "alterId"), message: "An alterId above 0 turns on the old VMess format, which can be detected.", suggestion: "Set alterId to 0." });
      }
      break;
    case "tuic":
      for (const [index, user] of users(inbound)) checkUuidError(asString(user.uuid), joinPointer(path, "users", index, "uuid"), report);
      if (tls && asStrings(tls.alpn).length === 0) {
        report.warn({ code: "SBK_TUIC_ALPN", path: joinPointer(path, "tls", "alpn"), message: "TUIC clients offer the ALPN h3. A sing-box server without alpn does not confirm it, and some clients then disconnect.", suggestion: 'Set alpn to ["h3"].' });
      }
      break;
    case "shadowsocks":
      checkShadowsocksInbound(inbound, path, report, managed);
      break;
    case "naive":
      if (!managed && users(inbound).length === 0) report.error({ code: "SBK_USERS_MISSING", path: joinPointer(path, "users"), message: "A naive inbound does not start without users." });
      if (!tls && !(asStrings(inbound.network).length > 0 && !asStrings(inbound.network).includes("udp"))) {
        report.error({ code: "SBK_TLS_REQUIRED", path: joinPointer(path, "tls"), message: "naive needs TLS for QUIC, which is on by default.", suggestion: 'Turn TLS on, or set network to "tcp" behind a proxy that does TLS.' });
      }
      break;
    case "anytls":
      checkPadding(inbound, path, report);
      break;
    case "trojan":
      if (Object.keys(asObject(inbound.fallback_for_alpn)).length > 0 && !tls) {
        report.error({ code: "SBK_TROJAN_FALLBACK", path: joinPointer(path, "fallback_for_alpn"), message: "fallback_for_alpn needs TLS." });
      }
      break;
    case "shadowtls":
      checkShadowTlsInbound(inbound, path, report, managed);
      break;
    case "snell":
      if (asString(inbound.psk) === "") report.error({ code: "SBK_PASSWORD_MISSING", path: joinPointer(path, "psk"), message: "Snell needs a pre-shared key." });
      break;
    case "cloudflared":
      if (asString(inbound.token) === "") report.error({ code: "SBK_CLOUDFLARED_TOKEN", path: joinPointer(path, "token"), message: "The tunnel needs its token.", suggestion: "Copy it from the Cloudflare dashboard." });
      break;
    case "tun":
      if (inbound.auto_redirect === true && inbound.auto_route !== true) {
        report.error({ code: "SBK_TUN_AUTO_REDIRECT", path: joinPointer(path, "auto_redirect"), message: "auto_redirect needs auto_route.", suggestion: "Set auto_route to true." });
      }
      break;
  }
}

/** Without TLS some protocols do not start, and others are not safe. */
function checkTlsPresence(item: JsonObject, path: string, side: "inbound" | "outbound", report: Report): void {
  const type = asString(item.type);
  if (enabledTls(item)) return;
  const at = joinPointer(path, "tls");
  if (TLS_REQUIRED_TYPES.has(type) || (side === "outbound" && ["anytls", "naive", "shadowtls"].includes(type))) {
    report.error({ code: "SBK_TLS_REQUIRED", path: at, message: `${type} needs TLS.`, suggestion: "Turn TLS on." });
  } else if (side === "inbound" && TLS_EXPECTED_TYPES.has(type) && !isLoopback(item)) {
    report.warn({ code: "SBK_TLS_MISSING", category: "security", path: at, message: `${type} does not encrypt by itself. Without TLS, everyone on the way can read the traffic and the login.`, suggestion: "Turn TLS on, unless a proxy in front of sing-box does it." });
  }
}

/** Only local programs, such as a web server that does TLS, reach a loopback address. */
function isLoopback(item: JsonObject): boolean {
  const ip = parseIp(asString(item.listen) || "127.0.0.1");
  if (!ip) return false;
  return ip.version === 4 ? ip.bytes[0] === 127 : ip.bytes.every((byte, index) => byte === (index === 15 ? 1 : 0));
}

function checkRealityCarrier(item: JsonObject, path: string, report: Report): void {
  const type = asString(item.type);
  const quicTransport = asObject(item.transport).type === "quic";
  if (type === "naive") {
    // An outbound has its own check.
    if (asList(item.network).join() === "udp") report.error({ code: "SBK_REALITY_QUIC", path: joinPointer(path, "tls", "reality"), message: "REALITY works over TCP only, and network is udp.", suggestion: "Use a certificate." });
    else if (Array.isArray(item.users) || item.listen_port !== undefined) report.warn({ code: "SBK_REALITY_NAIVE", path: joinPointer(path, "tls", "reality"), message: "naive clients do not support REALITY.", suggestion: "Use a certificate." });
    return;
  }
  if (!TLS_REQUIRED_TYPES.has(type) && !quicTransport) return;
  report.error({ code: "SBK_REALITY_QUIC", path: joinPointer(path, "tls", "reality"), message: `REALITY works over TCP only, not with ${quicTransport ? "the QUIC transport" : type}.`, suggestion: "Use a certificate." });
}

function checkTransport(item: JsonObject, path: string, report: Report): void {
  const transport = asObject(item.transport);
  const at = joinPointer(path, "transport");
  if (transport.type === null && Object.values(transport).some((value) => value !== null && value !== "")) {
    report.error({ code: "SBK_TRANSPORT_TYPE", path: joinPointer(at, "type"), message: "The transport has settings but no type.", suggestion: "Choose a type, or remove the transport." });
  }
  if (transport.type === "quic" && !enabledTls(item)) {
    report.error({ code: "SBK_TLS_REQUIRED", path: joinPointer(path, "tls"), message: "The QUIC transport needs TLS.", suggestion: "Turn TLS on." });
  }
  if (transport.type === "ws" && Number(transport.max_early_data) > 0 && asString(transport.early_data_header_name) === "") {
    report.warn({ code: "SBK_WS_EARLY_DATA", path: joinPointer(at, "early_data_header_name"), message: "Without early_data_header_name the early data goes into the path. Clients made for Xray send it in a header.", suggestion: 'Use "Sec-WebSocket-Protocol".' });
  }
  for (const name of ["path", "service_name"]) {
    const value = asString(transport[name]);
    if (name === "path" && value !== "" && !value.startsWith("/")) {
      report.warn({ code: "SBK_TRANSPORT_PATH", path: joinPointer(at, name), message: "sing-box adds a slash in front of this path. Clients that do not will ask for another one.", suggestion: `Write "/${value}".` });
    }
  }
}

function checkObfs(item: JsonObject, path: string, report: Report): void {
  if (item.type !== "hysteria2" || !isJsonObject(item.obfs)) return;
  if (asString(item.obfs.password) === "") report.error({ code: "SBK_PASSWORD_MISSING", path: joinPointer(path, "obfs", "password"), message: "The obfuscation needs a password." });
}

/** The slowest speed TCP Brutal takes, in Mbit/s. */
const BRUTAL_MINIMUM = (65536 * 8) / 1_000_000;

function checkBrutal(item: JsonObject, path: string, report: Report): void {
  const multiplex = asObject(item.multiplex);
  const brutal = asObject(multiplex.brutal);
  if (multiplex.enabled === true && brutal.enabled === true) {
    for (const name of ["up_mbps", "down_mbps"]) {
      if (!(Number(brutal[name]) >= BRUTAL_MINIMUM)) report.error({ code: "SBK_SPEED_MISSING", path: joinPointer(path, "multiplex", "brutal", name), message: "TCP Brutal needs a speed of 1 Mbit/s or more in both directions." });
    }
  }
  if (item.type !== "hysteria") return;
  for (const name of ["up", "down"]) {
    if (!isSpeed(item[name]) && !(Number(item[`${name}_mbps`]) > 0)) {
      report.error({ code: "SBK_SPEED_MISSING", path: joinPointer(path, `${name}_mbps`), message: `Hysteria needs the ${name === "up" ? "upload" : "download"} speed of the server or client it runs on.`, suggestion: `Set ${name}_mbps.` });
    }
  }
}

function isSpeed(value: JsonValue | undefined): boolean {
  return typeof value === "number" ? value > 0 : /[1-9]/.test(asString(value));
}

function checkUuidWarning(value: string, path: string, report: Report): void {
  if (isUuid(value)) return;
  report.warn({ code: "SBK_UUID", path, message: "This is not a UUID. sing-box makes one out of the text, but not all clients do the same.", suggestion: "Generate one with generateUuid()." });
}

function checkUuidError(value: string, path: string, report: Report): void {
  if (isUuid(value)) return;
  report.error({ code: "SBK_UUID", path, message: "TUIC needs a UUID here.", suggestion: "Generate one with generateUuid()." });
}

/** `flow` of a user, of an outbound, or of a whole inbound on a node. */
export function checkFlow(item: JsonObject, flow: string, path: string, report: Report): void {
  if (flow === "") return;
  if (flow !== VISION_FLOW) {
    report.warn({ code: "SBK_FLOW_UNKNOWN", path, message: `sing-box only knows the flow "${VISION_FLOW}". Connections with another one fail.`, suggestion: `Use "${VISION_FLOW}" or leave it out.` });
  } else if (!enabledTls(item)) {
    report.warn({ code: "SBK_FLOW_TLS", path, message: "Vision needs TLS or REALITY on the same inbound.", suggestion: "Turn TLS on, or remove the flow." });
  } else if (asString(asObject(item.transport).type) !== "") {
    report.warn({ code: "SBK_FLOW_TRANSPORT", path, message: "Vision works on plain TCP only, not over a transport.", suggestion: "Remove the transport, or remove the flow." });
  }
}

/** A server cuts a key that is too long, a client refuses it. */
export function checkShadowsocks2022Key(method: string, password: string, path: string, report: Report, client = false): void {
  const size = SHADOWSOCKS_2022_KEY_SIZES[method];
  if (size === undefined) return;
  const suggestion = `Generate one with generateShadowsocksPassword("${method}").`;
  const length = base64ToBytes(password)?.length;
  if (password === "" || length === undefined || (client ? length !== size : length < size)) {
    report.error({ code: "SBK_SS2022_KEY", path, message: `${method} needs a key of ${size} bytes in base64${length ? `, not ${length}` : ""}.`, suggestion });
  } else if (length > size) {
    report.warn({ code: "SBK_SS2022_KEY", path, message: `${method} needs a key of ${size} bytes, not ${length}. sing-box shortens it, other clients refuse it.`, suggestion });
  }
}

function checkShadowsocksInbound(inbound: JsonObject, path: string, report: Report, managed: boolean): void {
  const method = asString(inbound.method);
  const password = asString(inbound.password);
  const at = (...keys: (string | number)[]) => joinPointer(path, ...keys);
  const [people, destinations] = [users(inbound), sectionItems(inbound, "destinations")];
  if (people.length > 0 && destinations.length > 0) report.error({ code: "SBK_SHADOWSOCKS_MODE", path: at("destinations"), message: "users and destinations cannot be combined." });
  if (inbound.managed === true && people.length + destinations.length > 0) report.error({ code: "SBK_SHADOWSOCKS_MODE", path: at("managed"), message: "A managed server gets its users from the service, so it takes no users and no destinations." });
  if (destinations.length > 0 && !isShadowsocks2022(method)) {
    report.error({ code: "SBK_SHADOWSOCKS_METHOD", path: at("method"), message: "A relay with destinations needs a Shadowsocks 2022 method." });
  } else if ((people.length > 0 || destinations.length > 0 || inbound.managed === true || managed) && !isMultiUserMethod(method)) {
    report.error({ code: "SBK_SHADOWSOCKS_METHOD", path: at("method"), message: `${method || "This method"} does not support several users.`, suggestion: "Use 2022-blake3-aes-128-gcm or an AEAD method such as aes-256-gcm." });
  }
  if (isShadowsocks2022(method)) {
    checkShadowsocks2022Key(method, password, at("password"), report);
    for (const [name, list] of [["users", people], ["destinations", destinations]] as const) {
      for (const [index, item] of list) checkShadowsocks2022Key(method, asString(item.password), at(name, index, "password"), report);
    }
  } else {
    if (people.length === 0 && !managed && inbound.managed !== true && method !== "none" && password === "") {
      report.error({ code: "SBK_PASSWORD_MISSING", path: at("password"), message: "Shadowsocks needs a password.", suggestion: `Generate one with generateShadowsocksPassword("${method}").` });
    }
    for (const [index, user] of people) {
      if (asString(user.password) === "") report.error({ code: "SBK_PASSWORD_MISSING", path: at("users", index, "password"), message: "The user needs a password." });
    }
  }
  if (method === "none") report.warn({ code: "SBK_SHADOWSOCKS_NONE", category: "security", path: at("method"), message: "The method none does not encrypt.", suggestion: "Use 2022-blake3-aes-128-gcm." });
}

export function isMultiUserMethod(method: string): boolean {
  return (SHADOWSOCKS_AEAD_METHODS as readonly string[]).includes(method) || (isShadowsocks2022(method) && method !== SHADOWSOCKS_SINGLE_USER_2022);
}

function checkPadding(inbound: JsonObject, path: string, report: Report): void {
  const lines = asStrings(inbound.padding_scheme).join("\n").split("\n");
  if (asList(inbound.padding_scheme).length === 0) return;
  if (!lines.some((line) => /^stop=[+-]?\d+$/.test(line))) {
    report.error({ code: "SBK_ANYTLS_PADDING", path: joinPointer(path, "padding_scheme"), message: "The padding scheme needs a line such as stop=8.", suggestion: "Remove padding_scheme to use the default one." });
  }
  for (const line of lines) {
    if (line === "" || line.startsWith("stop=") || /^\d+=(\d+-\d+|c)(,(\d+-\d+|c))*$/.test(line)) continue;
    report.warn({ code: "SBK_ANYTLS_PADDING", path: joinPointer(path, "padding_scheme"), message: `sing-box ignores the padding line ${JSON.stringify(line)}, or parts of it.`, suggestion: "Write lines such as 1=100-400 or 2=400-500,c,500-1000." });
  }
}

function checkShadowTlsInbound(inbound: JsonObject, path: string, report: Report, managed: boolean): void {
  const version = Number(inbound.version ?? 1) || 1;
  const handshake = asObject(inbound.handshake);
  const wildcard = !["", "off"].includes(asString(inbound.wildcard_sni));
  if (asString(handshake.server) === "" && !wildcard) {
    report.error({ code: "SBK_SHADOWTLS_HANDSHAKE", path: joinPointer(path, "handshake"), message: "ShadowTLS needs the address of a real TLS server.", suggestion: "Set handshake.server and handshake.server_port." });
  }
  if (version === 3 && !managed && users(inbound).length === 0) report.error({ code: "SBK_USERS_MISSING", path: joinPointer(path, "users"), message: "ShadowTLS version 3 needs users." });
  if (version < 3) report.warn({ code: "SBK_SHADOWTLS_VERSION", category: "security", path: joinPointer(path, "version"), message: `ShadowTLS version ${version} can be detected.`, suggestion: "Use version 3." });
}

export function checkOutbound(outbound: JsonObject, path: string, report: Report): void {
  const type = asString(outbound.type);
  const tls = enabledTls(outbound);
  if (tls) checkOutboundTls(tls, joinPointer(path, "tls"), report);
  checkTlsPresence(outbound, path, "outbound", report);
  if (enabledReality(outbound)) checkRealityCarrier(outbound, path, report);
  checkTransport(outbound, path, report);
  checkObfs(outbound, path, report);
  checkBrutal(outbound, path, report);
  checkDialer(outbound, path, report);

  switch (type) {
    case "vless":
      checkUuidWarning(asString(outbound.uuid), joinPointer(path, "uuid"), report);
      if (asString(outbound.flow) !== "" && outbound.flow !== VISION_FLOW) report.error({ code: "SBK_FLOW_UNKNOWN", path: joinPointer(path, "flow"), message: `sing-box only knows the flow "${VISION_FLOW}".` });
      else checkFlow(outbound, asString(outbound.flow), joinPointer(path, "flow"), report);
      if (!["", "xudp", "packetaddr"].includes(asString(outbound.packet_encoding))) report.error({ code: "SBK_PACKET_ENCODING", path: joinPointer(path, "packet_encoding"), message: 'packet_encoding is "xudp", "packetaddr" or empty.' });
      break;
    case "vmess":
      checkUuidWarning(asString(outbound.uuid), joinPointer(path, "uuid"), report);
      break;
    case "tuic":
      checkUuidError(asString(outbound.uuid), joinPointer(path, "uuid"), report);
      if (outbound.udp_over_stream === true && asString(outbound.udp_relay_mode) !== "") {
        report.error({ code: "SBK_TUIC_UDP", path: joinPointer(path, "udp_over_stream"), message: "udp_over_stream and udp_relay_mode cannot be used together." });
      }
      break;
    case "shadowsocks": {
      const method = asString(outbound.method);
      const parts = asString(outbound.password).split(":");
      if (isShadowsocks2022(method)) parts.forEach((part) => checkShadowsocks2022Key(method, part, joinPointer(path, "password"), report, true));
      else if (method !== "none" && asString(outbound.password) === "") report.error({ code: "SBK_PASSWORD_MISSING", path: joinPointer(path, "password"), message: "Shadowsocks needs a password." });
      break;
    }
    case "naive":
      checkNaiveOutbound(tls ?? {}, joinPointer(path, "tls"), report);
      break;
    case "anytls":
      if (outbound.tcp_fast_open === true) report.error({ code: "SBK_ANYTLS_FAST_OPEN", path: joinPointer(path, "tcp_fast_open"), message: "tcp_fast_open does not work with anytls." });
      break;
    case "direct":
      if (asString(outbound.detour) !== "") report.error({ code: "SBK_DIRECT_DETOUR", path: joinPointer(path, "detour"), message: "A direct outbound cannot use detour.", suggestion: "Point the rules at the other outbound instead." });
      break;
    case "ssh":
      if (asString(outbound.private_key) !== "" || Array.isArray(outbound.private_key)) {
        if (!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(asStrings(outbound.private_key).join("\n"))) report.error({ code: "SBK_TLS_PEM", path: joinPointer(path, "private_key"), message: "The key is not in PEM format.", suggestion: "Paste the whole text with its BEGIN and END lines, or use private_key_path for a file." });
      }
      break;
    case "selector":
    case "urltest":
      checkGroup(outbound, path, report);
      break;
  }
}

const NAIVE_UNSUPPORTED = ["disable_sni", "insecure", "alpn", "min_version", "max_version", "cipher_suites", "curve_preferences", "client_certificate", "client_certificate_path", "client_key", "client_key_path", "fragment", "record_fragment", "kernel_tx", "kernel_rx"];

function checkNaiveOutbound(tls: JsonObject, path: string, report: Report): void {
  const used = NAIVE_UNSUPPORTED.filter((name) => tls[name] === true || asStrings(tls[name]).some((item) => item !== ""));
  for (const name of ["utls", "reality"]) if (asObject(tls[name]).enabled === true) used.push(name);
  for (const name of used) {
    report.error({ code: "SBK_NAIVE_TLS", path: joinPointer(path, name), message: `The naive outbound does not support ${name}. It uses the network code of Chromium.`, suggestion: `Remove ${name}.` });
  }
}

function checkGroup(outbound: JsonObject, path: string, report: Report): void {
  const members = asStrings(outbound.outbounds);
  if (members.length === 0) report.error({ code: "SBK_GROUP_EMPTY", path: joinPointer(path, "outbounds"), message: "The group has no outbounds." });
  members.forEach((tag, index) => {
    if (members.indexOf(tag) !== index) report.error({ code: "SBK_GROUP_DUPLICATE", path: joinPointer(path, "outbounds", index), message: `"${tag}" is in the group twice.` });
  });
  const fallback = asString(outbound.default);
  if (outbound.type === "selector" && fallback !== "" && !members.includes(fallback)) {
    report.error({ code: "SBK_GROUP_DEFAULT", path: joinPointer(path, "default"), message: `The default "${fallback}" is not in the group.`, suggestion: "Add it to outbounds, or choose one of them." });
  }
  if (outbound.type === "urltest") {
    const interval = parseDuration(asString(outbound.interval)) || 180_000;
    const idle = parseDuration(asString(outbound.idle_timeout)) || 1_800_000;
    if (interval > idle) report.error({ code: "SBK_URLTEST_INTERVAL", path: joinPointer(path, "interval"), message: "interval must not be longer than idle_timeout, which is 30m by default." });
  }
}

function checkDialer(item: JsonObject, path: string, report: Report): void {
  const bound = ["bind_interface", "inet4_bind_address", "inet6_bind_address"].filter((name) => asString(item[name]) !== "");
  if (item.tcp_fast_open === true) bound.push("tcp_fast_open");
  if (bound.length > 0 && asString(item.network_strategy) !== "") {
    report.error({ code: "SBK_DIAL_CONFLICT", path: joinPointer(path, "network_strategy"), message: `network_strategy cannot be used with ${bound.join(", ")}.` });
  }
}

/** A WireGuard key: 32 bytes in standard base64. */
function checkWireguardKey(value: string, path: string, name: string, report: Report): void {
  if (base64ToBytes(value)?.length === 32) return;
  report.error({ code: "SBK_WIREGUARD_KEY", path, message: `The WireGuard ${name} must be 32 bytes in base64.`, suggestion: "Generate a pair with generateWireguardKeyPair()." });
}

function hasAny(item: JsonObject, names: readonly string[]): boolean {
  return names.some((name) => asList(item[name]).some((value) => value !== ""));
}

function checkOpenvpn(endpoint: JsonObject, path: string, report: Report): void {
  const at = (...keys: string[]) => joinPointer(path, ...keys);
  const isServer = endpoint.type === "openvpn-server";
  if (isServer) {
    if (asList(endpoint.address).length === 0) report.error({ code: "SBK_OPENVPN_ADDRESS", path: at("address"), message: "An OpenVPN server needs the network it gives addresses from.", suggestion: 'Set address, such as ["10.8.0.1/24"].' });
  } else {
    const [one, many] = [asString(endpoint.server) !== "", asList(endpoint.servers).length > 0];
    if (!one && !many) report.error({ code: "SBK_OPENVPN_ADDRESS", path: at("server"), message: "An OpenVPN client needs a server." });
    if (one && many) report.error({ code: "SBK_OPENVPN_ADDRESS", path: at("servers"), message: "server and servers cannot be used together." });
  }
  if (endpoint.mode === "static_key") {
    if (isJsonObject(endpoint.tls)) report.error({ code: "SBK_OPENVPN_MODE", path: at("tls"), message: "The mode static_key does not use TLS." });
    if (!hasAny(endpoint, ["static_key", "static_key_path"])) report.error({ code: "SBK_OPENVPN_MODE", path: at("static_key"), message: "The mode static_key needs static_key or static_key_path." });
    return;
  }
  for (const name of ["static_key", "static_key_path", "key_direction", "cipher"]) {
    if (hasAny(endpoint, [name])) report.error({ code: "SBK_OPENVPN_MODE", path: at(name), message: `${name} only works in the mode static_key.` });
  }
  const tls = endpoint.tls;
  if (!isJsonObject(tls)) {
    report.error({ code: "SBK_TLS_REQUIRED", path: at("tls"), message: "OpenVPN needs tls, except in the mode static_key." });
    return;
  }
  for (const name of isServer ? ["certificate", "key"] : ["certificate"]) {
    if (hasAny(tls, [name, `${name}_path`]) || (name === "certificate" && !isServer && hasAny(tls, ["peer_fingerprint"]))) continue;
    report.error({ code: "SBK_TLS_CERTIFICATE_MISSING", path: at("tls", name), message: isServer ? `The OpenVPN server needs ${name} or ${name}_path.` : "The OpenVPN client needs the certificate of the authority that signed the server's.", suggestion: `Set tls.${name}_path.` });
  }
}

export function checkEndpoint(endpoint: JsonObject, path: string, report: Report): void {
  checkDialer(endpoint, path, report);
  if (endpoint.type === "openvpn-client" || endpoint.type === "openvpn-server") checkOpenvpn(endpoint, path, report);
  if (endpoint.type === "openconnect" && asString(endpoint.server) === "") report.error({ code: "SBK_OPENCONNECT_SERVER", path: joinPointer(path, "server"), message: "OpenConnect needs a server." });
  if (endpoint.type !== "wireguard") return;
  checkWireguardKey(asString(endpoint.private_key), joinPointer(path, "private_key"), "private key", report);
  if (asString(endpoint.detour) !== "" && Number(endpoint.listen_port) > 0) {
    report.error({ code: "SBK_WIREGUARD_DETOUR", path: joinPointer(path, "listen_port"), message: "listen_port and detour cannot be used together." });
  }
  for (const [index, peer] of sectionItems(endpoint, "peers")) {
    const at = joinPointer(path, "peers", index);
    checkWireguardKey(asString(peer.public_key), joinPointer(at, "public_key"), "public key", report);
    if (asString(peer.pre_shared_key) !== "") checkWireguardKey(asString(peer.pre_shared_key), joinPointer(at, "pre_shared_key"), "pre-shared key", report);
    if (asList(peer.allowed_ips).length === 0) report.error({ code: "SBK_WIREGUARD_ALLOWED_IPS", path: joinPointer(at, "allowed_ips"), message: "The peer needs allowed_ips.", suggestion: 'Use ["0.0.0.0/0", "::/0"] for all traffic.' });
    const reserved = asList(peer.reserved).length;
    if (Array.isArray(peer.reserved) && reserved > 0 && reserved !== 3) report.error({ code: "SBK_WIREGUARD_RESERVED", path: joinPointer(at, "reserved"), message: `reserved must be 3 bytes, not ${reserved}.` });
  }
}

export function checkProtocols({ config, report }: ValidationContext, isManaged: (inbound: JsonObject) => boolean): void {
  for (const [index, inbound] of sectionItems(config, "inbounds")) checkInbound(inbound, joinPointer("/inbounds", index), report, isManaged(inbound));
  for (const [index, outbound] of sectionItems(config, "outbounds")) checkOutbound(outbound, joinPointer("/outbounds", index), report);
  for (const [index, endpoint] of sectionItems(config, "endpoints")) checkEndpoint(endpoint, joinPointer("/endpoints", index), report);
}
