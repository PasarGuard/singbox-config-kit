import { beforeAll, describe, expect, test } from "bun:test";
import type { JsonObject } from "../../src/core/types.js";
import { generateClientConfig, inboundToOutbound, uriToOutbound } from "../../src/exporters/index.js";
import { getUserLogin, type PanelCredentials } from "../../src/pasarguard/index.js";
import { createPresetInbound, singboxPresets } from "../../src/presets/index.js";
import panel from "../fixtures/panel.json";
import { tls, writeCertificate } from "../fixtures/cases.js";
import { check, mapPool, singboxBinary, start } from "../helpers/singbox.js";

const user = panel.user as PanelCredentials;
const files = { certificatePath: tls.certificate_path as string, keyPath: tls.key_path as string };

const outbounds = singboxPresets.map(({ id }) => {
  const inbound = createPresetInbound(id, files) as unknown as JsonObject;
  const result = inboundToOutbound(inbound, getUserLogin(inbound, user) ?? {}, { address: "server.example.com", serverName: "example.com" });
  if (!result.ok) throw new Error(JSON.stringify(result.errors));
  return result.value;
});

describe.skipIf(!singboxBinary)("exported client configs", () => {
  beforeAll(writeCertificate);

  test("pass sing-box check", async () => {
    const links = panel.cases.map(({ name, link }) => {
      const result = uriToOutbound(link);
      return [`link ${name}`, result.ok ? generateClientConfig([result.value], { mode: "mixed" }) : result.errors] as const;
    });
    const configs: (readonly [string, unknown])[] = [["tun", generateClientConfig(outbounds)], ["mixed", generateClientConfig(outbounds, { mode: "mixed" })], ["empty", generateClientConfig([])], ...links];
    const lines = await mapPool(configs, 6, async ([name, config]) => {
      const complaint = await check(config);
      return complaint === undefined ? undefined : `${name}: ${complaint}`;
    });
    expect(lines.filter(Boolean)).toEqual([]);
  }, 60_000);

  test("start", async () => {
    expect(await start(generateClientConfig(outbounds, { mode: "mixed", port: 23456 }))).toBeUndefined();
  }, 20_000);
});
