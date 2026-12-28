import { base64UrlToBytes } from "../core/base64.js";
import { asObject, asString, asStrings, joinPointer } from "../core/json.js";
import type { JsonObject } from "../core/types.js";
import { TLS_CIPHER_SUITES } from "../singbox/facts.js";
import type { Report } from "./report.js";

function isSet(value: unknown): boolean {
  return value !== undefined && value !== null && value !== "" && !(Array.isArray(value) && value.length === 0);
}

export function checkShortId(value: string, path: string, report: Report): void {
  if (/^([0-9a-f]{2}){0,8}$/i.test(value)) return;
  report.error({ code: "SBK_REALITY_SHORT_ID", path, message: "A REALITY short ID is hexadecimal, with an even number of digits and 16 at most.", suggestion: "Generate one with generateRealityShortId()." });
}

export function checkRealityKey(value: string, path: string, name: string, report: Report): void {
  if (base64UrlToBytes(value)?.length === 32) return;
  report.error({ code: "SBK_REALITY_KEY", path, message: `The REALITY ${name} must be 32 bytes in URL-safe base64 without padding.`, suggestion: "Generate a pair with generateRealityKeyPair()." });
}

function checkCipherSuites(tls: JsonObject, path: string, report: Report): void {
  asStrings(tls.cipher_suites).forEach((suite, index) => {
    if ((TLS_CIPHER_SUITES as readonly string[]).includes(suite)) return;
    report.error({ code: "SBK_TLS_CIPHER_SUITE", path: Array.isArray(tls.cipher_suites) ? joinPointer(path, "cipher_suites", index) : joinPointer(path, "cipher_suites"), message: `sing-box does not know the cipher suite "${suite}".`, suggestion: `Use one of ${TLS_CIPHER_SUITES.join(", ")}.` });
  });
}

function checkVersions(tls: JsonObject, path: string, report: Report): void {
  const [min, max] = [Number(tls.min_version), Number(tls.max_version)];
  if (min > max) report.warn({ code: "SBK_TLS_VERSION_ORDER", path: joinPointer(path, "min_version"), message: "The lowest TLS version is higher than the highest one, so no client can connect." });
}

const CERTIFICATE_FIELDS = ["certificate", "certificate_path", "key", "key_path"] as const;
const CLIENT_CERTIFICATE_FIELDS = ["client_certificate", "client_certificate_path", "client_certificate_public_key_sha256"] as const;

export function checkInboundTls(tls: JsonObject, path: string, report: Report): void {
  checkCipherSuites(tls, path, report);
  checkVersions(tls, path, report);
  const reality = asObject(tls.reality);
  const acme = asStrings(asObject(tls.acme).domain).length > 0;
  if (reality.enabled === true) {
    checkInboundReality(tls, reality, acme, path, report);
    return;
  }

  const provider = isSet(tls.certificate_provider);
  if (provider && isSet(tls.acme)) {
    report.error({ code: "SBK_TLS_CERTIFICATE_SOURCE", path: joinPointer(path, "acme"), message: "certificate_provider and acme cannot be used together.", suggestion: "Keep certificate_provider. acme is deprecated." });
  } else if (provider || acme) {
    if (tls.insecure === true) report.error({ code: "SBK_TLS_INSECURE_SERVER", path: joinPointer(path, "insecure"), message: "insecure on an inbound makes sing-box create a certificate, which a certificate provider already does.", suggestion: "Remove insecure." });
  } else {
    const certificate = isSet(tls.certificate) || isSet(tls.certificate_path);
    const key = isSet(tls.key) || isSet(tls.key_path);
    if ((!certificate || !key) && !(!certificate && !key && tls.insecure === true)) {
      report.error({
        code: "SBK_TLS_CERTIFICATE_MISSING",
        path,
        message: certificate ? "The key of the certificate is missing." : key ? "The certificate of the key is missing." : "TLS needs a certificate and its key.",
        suggestion: "Set certificate_path and key_path, use a certificate provider, or use REALITY."
      });
    }
    if (isSet(tls.certificate) && !/-----BEGIN (TRUSTED )?CERTIFICATE-----/.test(asStrings(tls.certificate).join("\n"))) {
      report.error({ code: "SBK_TLS_PEM", path: joinPointer(path, "certificate"), message: "The certificate is not in PEM format.", suggestion: "Paste the whole text with its BEGIN and END lines, or use certificate_path for a file." });
    }
    if (isSet(tls.key) && !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(asStrings(tls.key).join("\n"))) {
      report.error({ code: "SBK_TLS_PEM", path: joinPointer(path, "key"), message: "The key is not in PEM format.", suggestion: "Paste the whole text with its BEGIN and END lines, or use key_path for a file." });
    }
  }

  const authentication = asString(tls.client_authentication);
  const sources = CLIENT_CERTIFICATE_FIELDS.filter((name) => isSet(tls[name]));
  if (["verify-if-given", "require-and-verify"].includes(authentication) && sources.length === 0) {
    report.error({ code: "SBK_TLS_CLIENT_AUTH", path: joinPointer(path, "client_authentication"), message: `client_authentication "${authentication}" needs the certificate of a client authority.`, suggestion: "Set client_certificate_path." });
  }
  if (isSet(tls.client_certificate_public_key_sha256) && sources.length > 1 && !["request", "require-any"].includes(authentication)) {
    report.error({ code: "SBK_TLS_CLIENT_AUTH", path: joinPointer(path, "client_certificate_public_key_sha256"), message: "client_certificate_public_key_sha256 cannot be combined with client_certificate or client_certificate_path." });
  }
}

function checkInboundReality(tls: JsonObject, reality: JsonObject, acme: boolean, path: string, report: Report): void {
  const conflicts = [
    ...CERTIFICATE_FIELDS.filter((name) => isSet(tls[name])),
    ...CLIENT_CERTIFICATE_FIELDS.filter((name) => isSet(tls[name])),
    ...(isSet(tls.certificate_provider) ? ["certificate_provider"] : []),
    ...(acme ? ["acme"] : []),
    ...(isSet(tls.curve_preferences) ? ["curve_preferences"] : []),
    ...(isSet(tls.client_authentication) && tls.client_authentication !== "no" ? ["client_authentication"] : []),
    ...(asObject(tls.ech).enabled === true ? ["ech"] : [])
  ];
  for (const name of conflicts) {
    report.error({ code: "SBK_REALITY_CONFLICT", path: joinPointer(path, name), message: `${name} cannot be used with REALITY.`, suggestion: `Remove ${name}, or turn REALITY off.` });
  }
  const at = joinPointer(path, "reality");
  checkRealityKey(asString(reality.private_key), joinPointer(at, "private_key"), "private key", report);
  asStrings(reality.short_id).forEach((id, index) => checkShortId(id, Array.isArray(reality.short_id) ? joinPointer(at, "short_id", index) : joinPointer(at, "short_id"), report));
  if (!isSet(tls.server_name)) {
    report.warn({ code: "SBK_REALITY_SERVER_NAME", path: joinPointer(path, "server_name"), message: "REALITY only answers clients that ask for server_name. Without one, no client can connect.", suggestion: "Set it to a name that the handshake server has a certificate for." });
  }
  const handshake = asObject(reality.handshake);
  if (!isSet(handshake.server) || !(Number(handshake.server_port) > 0)) {
    report.warn({ code: "SBK_REALITY_HANDSHAKE", path: joinPointer(at, "handshake"), message: "REALITY needs the address and the port of a real TLS server to hide behind.", suggestion: "Set server and server_port, such as www.example.com and 443." });
  }
}

export function checkOutboundTls(tls: JsonObject, path: string, report: Report): void {
  checkCipherSuites(tls, path, report);
  checkVersions(tls, path, report);
  const [certificate, key] = [isSet(tls.client_certificate) || isSet(tls.client_certificate_path), isSet(tls.client_key) || isSet(tls.client_key_path)];
  if (certificate !== key) {
    report.error({ code: "SBK_TLS_CLIENT_AUTH", path, message: "The client certificate and its key belong together.", suggestion: "Set both client_certificate_path and client_key_path." });
  }
  const reality = asObject(tls.reality);
  if (reality.enabled !== true) return;
  if (asObject(tls.utls).enabled !== true) {
    report.error({ code: "SBK_REALITY_UTLS", path: joinPointer(path, "utls"), message: "A REALITY client needs uTLS.", suggestion: 'Set utls to {"enabled": true, "fingerprint": "chrome"}.' });
  }
  for (const name of ["spoof", "spoof_method"]) {
    if (isSet(tls[name])) report.error({ code: "SBK_REALITY_CONFLICT", path: joinPointer(path, name), message: `${name} cannot be used with REALITY.` });
  }
  checkRealityKey(asString(reality.public_key), joinPointer(path, "reality", "public_key"), "public key", report);
  checkShortId(asString(reality.short_id), joinPointer(path, "reality", "short_id"), report);
}
