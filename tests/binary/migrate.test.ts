import { describe, expect, test } from "bun:test";
import { migrateSingboxConfig } from "../../src/importers/index.js";
import { legacyCases } from "../fixtures/legacy.js";
import { check, mapPool, singboxBinary } from "../helpers/singbox.js";

describe.skipIf(!singboxBinary)("migrated configs", () => {
  test("pass sing-box check without a word about old options", async () => {
    const results = await mapPool(legacyCases(), 6, async ([name, before]) => {
      const complaint = await check(migrateSingboxConfig(before).config);
      return complaint === undefined ? undefined : `${name}: ${complaint}`;
    });
    expect(results.filter(Boolean)).toEqual([]);
  }, 60_000);

  test("were refused or deprecated before", async () => {
    const results = await mapPool(legacyCases(), 6, async ([name, before]) => ((await check(before)) === undefined ? name : undefined));
    // sing-box reads these without a word.
    expect(results.filter(Boolean)).toEqual(["Hysteria windows"]);
  }, 60_000);
});
