import { hash } from "@stablelib/sha256";
import { bytesToBase64, looseBase64ToBytes } from "../core/base64.js";
import { asString } from "../core/json.js";
import type { JsonObject, SingboxInbound } from "../core/types.js";
import type { ClientLogin } from "../exporters/types.js";
import { isShadowsocks2022, SHADOWSOCKS_2022_KEY_SIZES } from "../singbox/facts.js";
import type { PanelCredentials } from "./users.js";

/** The key node and panel make out of a user's password for Shadowsocks 2022. A key of the right length stays. */
export function shadowsocks2022UserKey(password: string, method: string): string {
  const size = SHADOWSOCKS_2022_KEY_SIZES[method] ?? 32;
  if (looseBase64ToBytes(password)?.length === size) return password;
  return bytesToBase64(hash(new TextEncoder().encode(password)).slice(0, size));
}

/**
 * The login of a panel user on a managed inbound. Undefined when the user lacks a credential for it. TUIC, AnyTLS and
 * naive have no credentials of their own: they use those of VLESS and Trojan.
 */
export function getUserLogin(inbound: SingboxInbound | JsonObject, credentials: PanelCredentials): ClientLogin | undefined {
  const item = inbound as JsonObject;
  const uuid = credentials.vless?.id;
  const password = credentials.trojan?.password;
  switch (item.type) {
    case "vless": {
      const flow = asString(item.flow);
      return uuid ? { uuid, ...(flow === "" ? {} : { flow }) } : undefined;
    }
    case "vmess":
      return credentials.vmess?.id ? { uuid: credentials.vmess.id } : undefined;
    case "trojan":
    case "anytls":
      return password ? { password } : undefined;
    case "shadowsocks": {
      const secret = credentials.shadowsocks?.password;
      const method = asString(item.method);
      if (!secret) return undefined;
      return { password: isShadowsocks2022(method) ? shadowsocks2022UserKey(secret, method) : secret };
    }
    case "hysteria2":
      return credentials.hysteria?.auth ? { password: credentials.hysteria.auth } : undefined;
    case "tuic":
      return uuid && password ? { uuid, password } : undefined;
    case "naive":
      return uuid && password ? { username: uuid, password } : undefined;
    default:
      return undefined;
  }
}
