import { describe, expect, test } from "bun:test";
import { validateSingboxConfig } from "../../src/validate/index.js";
import type { JsonValue } from "../../src/core/types.js";
import { cases, writeCertificate } from "../fixtures/cases.js";
import { mapPool, singboxBinary, start } from "../helpers/singbox.js";

/** Differences that are known and why they stay. */
const KNOWN_DIFFERENCES: Readonly<Record<string, string>> = {
  "field in capitals": "sing-box ignores the case of most field names. The kit asks for the documented spelling, which the panel and other tools rely on. The importer corrects it.",
  "empty unknown field in an inbound": "sing-box overlooks an unknown field there when its value is an empty list or object. It is still a mistake.",
  "local rule set without file": "The kit cannot see the files of the server."
};

/** The release of the program, when it is not the newest one the kit knows. */
const version = process.env.SINGBOX_VERSION ? { version: process.env.SINGBOX_VERSION } : {};

describe.skipIf(!singboxBinary)("agreement with sing-box", () => {
  test("the kit finds an error where sing-box does not start", async () => {
    writeCertificate();
    const all = cases().map(([name, config]) => [name, JSON.parse(JSON.stringify(config)) as JsonValue] as const);
    const verdicts = await mapPool(all, 10, async ([name, config]) => {
      const complaint = await start(config);
      const errors = validateSingboxConfig(config, version).filter((issue) => issue.severity === "error");
      const same = (complaint === undefined) === (errors.length === 0);
      return same ? undefined : `${name}: sing-box says ${complaint ?? "ok"}; the kit says ${errors.map((issue) => `${issue.path} ${issue.message}`).join(" | ") || "ok"}`;
    });
    const differences = verdicts.filter((line): line is string => line !== undefined && KNOWN_DIFFERENCES[line.split(":")[0] ?? ""] === undefined);
    expect(differences).toEqual([]);
  }, 240_000);
});
