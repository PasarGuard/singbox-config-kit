import { generateKeyPair, scalarMultBase } from "@stablelib/x25519";
import { base64ToBytes, base64UrlToBytes, bytesToBase64, bytesToBase64Url } from "../core/base64.js";
import { SHADOWSOCKS_2022_KEY_SIZES } from "../singbox/facts.js";

export type KeyPair = { readonly privateKey: string; readonly publicKey: string };

export function randomBytes(length: number): Uint8Array {
  const source = globalThis.crypto;
  if (!source?.getRandomValues) throw new Error("Secure random generation is not available.");
  return source.getRandomValues(new Uint8Array(length));
}

/** A REALITY key pair: `private_key` for the server, `public_key` for clients. */
export function generateRealityKeyPair(): KeyPair {
  const pair = generateKeyPair();
  return { privateKey: bytesToBase64Url(pair.secretKey), publicKey: bytesToBase64Url(pair.publicKey) };
}

/** The public key clients need for a REALITY private key. Undefined when the key is not valid. */
export function getRealityPublicKey(privateKey: string): string | undefined {
  const bytes = base64UrlToBytes(privateKey);
  return bytes?.length === 32 ? bytesToBase64Url(scalarMultBase(bytes)) : undefined;
}

/** `bytes` from 1 to 8. The longest one is the default. */
export function generateRealityShortId(bytes = 8): string {
  const length = Math.min(8, Math.max(1, Math.trunc(bytes)));
  return Array.from(randomBytes(length), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function generateWireguardKeyPair(): KeyPair {
  const pair = generateKeyPair();
  return { privateKey: bytesToBase64(pair.secretKey), publicKey: bytesToBase64(pair.publicKey) };
}

export function getWireguardPublicKey(privateKey: string): string | undefined {
  const bytes = base64ToBytes(privateKey);
  return bytes?.length === 32 ? bytesToBase64(scalarMultBase(bytes)) : undefined;
}

export function generateWireguardPresharedKey(): string {
  return bytesToBase64(randomBytes(32));
}

/** A random UUID, version 4. It also works on pages without HTTPS, where `crypto.randomUUID` is missing. */
export function generateUuid(): string {
  const bytes = randomBytes(16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

/** A password that is safe in links and headers. 16 bytes are 22 characters. */
export function generatePassword(bytes = 16): string {
  return bytesToBase64Url(randomBytes(bytes));
}

/** A key of the right length for Shadowsocks 2022 methods, and a password for the others. */
export function generateShadowsocksPassword(method: string): string {
  const size = SHADOWSOCKS_2022_KEY_SIZES[method];
  return size === undefined ? generatePassword() : bytesToBase64(randomBytes(size));
}
