import { describe, expect, test } from "bun:test";
import Ajv2020 from "ajv/dist/2020.js";
import type { JsonObject, JsonValue } from "../src/core/types.js";
import { getSingboxJsonSchema, getSingboxReleases } from "../src/singbox/release.js";
import type { SchemaNode } from "../src/singbox/schema-types.js";
import { SchemaValidator } from "../src/singbox/validator.js";
import { cases } from "./fixtures/cases.js";

/** The kit is more lenient where sing-box is: null means "not set", and an empty text passes in most enums. */
function isLenient(config: JsonValue): boolean {
  const text = JSON.stringify(config);
  return text.includes("null") || text.includes(':""');
}

describe("schema validator", () => {
  const distinct = [...new Map(getSingboxReleases().map((release) => [release.schema, release])).values()];
  for (const { version } of distinct) {
    test(`judges like a reference validator with the schema of ${version}`, () => {
      const schema = getSingboxJsonSchema({ version });
      const withoutFormats = JSON.parse(JSON.stringify(schema, (key, value: unknown) => (key === "format" ? undefined : value))) as SchemaNode;
      const reference = new Ajv2020({ strict: false }).compile(withoutFormats as object);
      const own = new SchemaValidator(withoutFormats);
      const differences = cases()
        .map(([name, config]) => [name, JSON.parse(JSON.stringify(config)) as JsonValue] as const)
        .filter(([, config]) => !isLenient(config))
        .filter(([, config]) => reference(config) !== (own.check(config).issues.length === 0))
        .map(([name]) => name);
      expect(differences).toEqual([]);
    }, 30_000);
  }

  test("names the wrong field instead of the whole inbound", () => {
    const validator = new SchemaValidator(getSingboxJsonSchema());
    const check = (inbound: JsonObject) => validator.check({ inbounds: [inbound] }).issues.map((issue) => [issue.code, issue.path, issue.suggestion]);
    expect(check({ type: "vless", listen_prt: 443 })).toEqual([["SBK_SCHEMA_UNKNOWN_FIELD", "/inbounds/0/listen_prt", 'Did you mean "listen_port"?']]);
    expect(check({ type: "vles" })).toEqual([["SBK_SCHEMA_UNKNOWN_TYPE", "/inbounds/0/type", 'Did you mean "vless"?']]);
    expect(check({ type: "vless", transport: { type: "ws", max_early_data: "1" } })).toEqual([["SBK_SCHEMA_TYPE", "/inbounds/0/transport/max_early_data", undefined]]);
    expect(check({ type: "tuic", congestion_control: "bbrr" })).toEqual([["SBK_SCHEMA_VALUE", "/inbounds/0/congestion_control", 'Did you mean "bbr"?']]);
    expect(check({})).toEqual([["SBK_SCHEMA_REQUIRED", "/inbounds/0", undefined]]);
  });
});
