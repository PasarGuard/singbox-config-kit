import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { join } from "node:path";
import packageJson from "../package.json";
import * as kit from "../src/index.js";

const root = join(import.meta.dir, "..");

describe("the package", () => {
  test("every export has a source file", () => {
    for (const [name, target] of Object.entries(packageJson.exports)) {
      expect([name, existsSync(join(root, target.default.replace("./dist/", "src/").replace(/\.js$/, ".ts")))]).toEqual([name, true]);
      expect(target.types).toBe(target.default.replace(/\.js$/, ".d.ts"));
    }
  });

  test("everything but /node runs in a browser", async () => {
    const entries = Object.entries(packageJson.exports).filter(([name]) => name !== "./node").map(([, target]) => join(root, target.default.replace("./dist/", "src/").replace(/\.js$/, ".ts")));
    for (const entry of new Set(entries)) {
      const result = await Bun.build({ entrypoints: [entry], target: "browser", minify: true });
      expect(result.success).toBe(true);
      const code = await (result.outputs[0] as Blob).text();
      // What node has and browsers do not, and what a strict content security policy forbids.
      expect([entry, code.match(/["'`]node:|\brequire\(|\bprocess\.|\bBuffer\b|\beval\(|new Function\b/g)]).toEqual([entry, null]);
    }
  });

  test("nothing runs on import, so that bundlers can drop what is not used", async () => {
    const entry = join(root, "tests", "fixtures", "only-links.ts");
    const result = await Bun.build({ entrypoints: [entry], target: "browser", minify: true });
    expect((result.outputs[0] as Blob).size).toBeLessThan(60_000);
  });

  test("the main entry has the names the README uses", () => {
    for (const name of ["validateSingboxConfig", "importSingboxConfig", "migrateSingboxConfig", "createDefaultSingboxConfig", "singboxPresets", "inboundToOutbound", "outboundToUri", "uriToOutbound", "generateClientConfig", "generateSubscription", "getInboundFormMetadata", "getLiveApplyImpact", "getUserLogin", "explainConfig", "diffConfigs", "analyzeConfig"]) {
      expect([name, name in kit]).toEqual([name, true]);
    }
  });
});
