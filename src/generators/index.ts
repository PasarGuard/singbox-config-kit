export * from "./defaults.js";
export {
  generatePassword,
  generateRealityKeyPair,
  generateRealityShortId,
  generateShadowsocksPassword,
  generateUuid,
  generateWireguardKeyPair,
  generateWireguardPresharedKey,
  getRealityPublicKey,
  getWireguardPublicKey
} from "./keys.js";
export type { KeyPair } from "./keys.js";
