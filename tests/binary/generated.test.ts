import { beforeAll, describe, expect, test } from "bun:test";
import type { JsonObject } from "../../src/core/types.js";
import { createDefaultEndpoint, createDefaultInbound, createDefaultOutbound } from "../../src/generators/index.js";
import { createDefaultSingboxConfig, createPresetInbound, singboxPresets } from "../../src/presets/index.js";
import { tls, writeCertificate } from "../fixtures/cases.js";
import { check, mapPool, singboxBinary } from "../helpers/singbox.js";
import { endpointTypes, inboundTypes, outboundTypes } from "../helpers/types.js";

const files = { certificatePath: tls.certificate_path as string, keyPath: tls.key_path as string };

/** What a default needs from the person who uses it, and what sing-box says until then. */
const NEEDS_INPUT: Readonly<Record<string, string>> = { "inbound cloudflared": "missing token" };

describe.skipIf(!singboxBinary)("generated configs", () => {
  beforeAll(writeCertificate);

  test("pass sing-box check", async () => {
    const configs: (readonly [string, unknown])[] = [
      ...inboundTypes.map((type) => [`inbound ${type}`, { inbounds: [createDefaultInbound(type, files)] }] as const),
      ...outboundTypes.map((type) => [`outbound ${type}`, { outbounds: [createDefaultOutbound("direct"), { ...createDefaultOutbound(type), tag: "x" }] }] as const),
      ...endpointTypes.map((type) => [`endpoint ${type}`, { endpoints: [replaceFiles(createDefaultEndpoint(type) as unknown as JsonObject)] }] as const),
      ...singboxPresets.map(({ id }) => [`preset ${id}`, { inbounds: [createPresetInbound(id, files)] }] as const),
      ["default config", createDefaultSingboxConfig({ target: "sing-box" })]
    ];
    const lines = await mapPool(configs, 6, async ([name, config]) => {
      const complaint = await check(config);
      return complaint === undefined || (NEEDS_INPUT[name] !== undefined && complaint.includes(NEEDS_INPUT[name])) ? undefined : `${name}: ${complaint}`;
    });
    expect(lines.filter(Boolean)).toEqual([]);
  }, 60_000);
});

function replaceFiles(endpoint: JsonObject): JsonObject {
  if (endpoint.type === "openvpn-client") return { ...endpoint, tls: { certificate_path: files.certificatePath } };
  return endpoint.type === "openvpn-server" ? { ...endpoint, tls: { ...(endpoint.tls as JsonObject), certificate_path: files.certificatePath, key_path: files.keyPath } } : endpoint;
}
