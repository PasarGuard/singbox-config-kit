/** Facts about protocols that the schema does not state. Read from the sing-box source of the releases in the manifest. */

export type Transport = "tcp" | "udp";

/** Shadowsocks ciphers with several users on one inbound. */
export const SHADOWSOCKS_AEAD_METHODS = ["aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"] as const;

/** Key length in bytes of the Shadowsocks 2022 ciphers. */
export const SHADOWSOCKS_2022_KEY_SIZES: Readonly<Record<string, number>> = {
  "2022-blake3-aes-128-gcm": 16,
  "2022-blake3-aes-256-gcm": 32,
  "2022-blake3-chacha20-poly1305": 32
};

export function isShadowsocks2022(method: string): boolean {
  return Object.hasOwn(SHADOWSOCKS_2022_KEY_SIZES, method);
}

/** The Shadowsocks 2022 cipher that cannot tell users apart. */
export const SHADOWSOCKS_SINGLE_USER_2022 = "2022-blake3-chacha20-poly1305";

export const VISION_FLOW = "xtls-rprx-vision";

export const TLS_CIPHER_SUITES = [
  "TLS_AES_128_GCM_SHA256",
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
  "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
  "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
  "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
] as const;

/** Inbounds and outbounds that do not start without TLS. */
export const TLS_REQUIRED_TYPES: ReadonlySet<string> = new Set(["hysteria", "hysteria2", "tuic"]);

/** Protocols that send what they carry in the clear, or without protection against replay, when TLS is off. */
export const TLS_EXPECTED_TYPES: ReadonlySet<string> = new Set(["anytls", "trojan", "vless"]);

/** Address an inbound listens on when `listen` is not set. */
export const DEFAULT_LISTEN = "127.0.0.1";
