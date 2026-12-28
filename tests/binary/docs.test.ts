import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { JsonObject, JsonValue } from "../../src/core/types.js";
import { parseJsonc } from "../../src/core/jsonc.js";
import { isJsonObject } from "../../src/core/json.js";
import { validateSingboxConfig } from "../../src/validate/index.js";
import { check, mapPool, singboxBinary } from "../helpers/singbox.js";

/** Source tree of the sing-box release under test. Its docs are read, not copied. */
const source = process.env.SINGBOX_SOURCE;

const TOP_LEVEL = new Set(["log", "dns", "ntp", "certificate", "certificate_providers", "http_clients", "network_namespaces", "endpoints", "inbounds", "outbounds", "route", "services", "experimental", "$schema"]);

/** Differences that are known and why they stay. */
const KNOWN_DIFFERENCES: Readonly<Record<string, string>> = {
  "manual/proxy/client.md:421": "The example names a rule set it does not define. The check does not look for it, the start fails."
};

/** The kit cannot see the files of the server. */
const MISSING_FILE = /: no such file or directory$/;

function examples(): { readonly name: string; readonly config: JsonObject }[] {
  const docs = join(source as string, "docs");
  const pages = (readdirSync(docs, { recursive: true }) as string[]).filter((page) => page.endsWith(".md") && !page.endsWith(".zh.md"));
  return pages.sort().flatMap((page) => {
    const text = readFileSync(join(docs, page), "utf8");
    return [...text.matchAll(/^( *)```json[^\n]*\n([\s\S]*?)^\1```/gm)].flatMap((match) => {
      const line = text.slice(0, match.index).split("\n").length;
      const parsed = parseJsonc((match[2] ?? "").replace(/^\s*\.\.\.,?\s*(\/\/.*)?$/gm, ""));
      const config = parsed.value as JsonValue | undefined;
      if (!isJsonObject(config) || Object.keys(config).length === 0 || !Object.keys(config).every((name) => TOP_LEVEL.has(name))) return [];
      return [{ name: `${page}:${line}`, config }];
    });
  });
}

describe.skipIf(!singboxBinary || !source)("examples in the docs of sing-box", () => {
  test("the kit and sing-box judge them alike", async () => {
    const all = examples();
    expect(all.length).toBeGreaterThan(80);
    const lines = await mapPool(all, 6, async ({ name, config }) => {
      const complaint = await check(config);
      const errors = validateSingboxConfig(config).filter((issue) => issue.severity === "error");
      if ((complaint === undefined) === (errors.length === 0)) return undefined;
      if (errors.length === 0 && MISSING_FILE.test(complaint ?? "")) return undefined;
      return `${name}: sing-box says ${complaint ?? "ok"}; the kit says ${errors.map((issue) => `${issue.path} ${issue.message}`).join(" | ") || "ok"}`;
    });
    expect(lines.filter((line): line is string => line !== undefined && KNOWN_DIFFERENCES[line.split(": ")[0] ?? ""] === undefined)).toEqual([]);
  }, 60_000);
});
