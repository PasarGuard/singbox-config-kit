import { describe, expect, test } from "bun:test";
import type { JsonObject } from "../src/core/types.js";
import { importSingboxConfig, migrateSingboxConfig } from "../src/importers/index.js";
import { validateSingboxConfig } from "../src/validate/index.js";
import { legacyCases } from "./fixtures/legacy.js";

describe("migrateSingboxConfig", () => {
  for (const [name, before, after] of legacyCases()) {
    test(name, () => {
      const input = JSON.stringify(before);
      const { config, changes } = migrateSingboxConfig(before);
      expect(JSON.stringify(before)).toBe(input);
      if (after) expect(config as JsonObject).toEqual(after);
      expect(changes.length).toBeGreaterThan(0);
      expect(validateSingboxConfig(config).filter((issue) => issue.severity === "error")).toEqual([]);
      // What is new already stays as it is.
      const again = migrateSingboxConfig(config);
      expect(again.changes).toEqual([]);
      expect(again.config).toEqual(config);
    });
  }
});

describe("importSingboxConfig", () => {
  test("survives hostile text", () => {
    const { ok, config } = importSingboxConfig('{"__proto__": {"polluted": 1}, "inbounds": [{"type": "constructor", "toString": 1}]}');
    expect(ok).toBe(false);
    expect(Object.keys(config ?? {})).toEqual(["__proto__", "inbounds"]);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(importSingboxConfig(`{"log": ${"[".repeat(20_000)}`).issues[0]?.message).toContain("too many levels");
  });

  test("reads comments and says where the text is broken", () => {
    const { config, ok } = importSingboxConfig('{\n // a comment\n "log": {"level": "warn",},\n}');
    expect([ok, config]).toEqual([true, { log: { level: "warn" } }]);
    const broken = importSingboxConfig('{\n "log": {"level" "warn"}\n}');
    expect(broken.config).toBeUndefined();
    expect(broken.issues[0]).toMatchObject({ code: "SBK_IMPORT_SYNTAX", message: "Line 2, column 18: A colon is missing after the name." });
    expect(importSingboxConfig("").issues[0]?.code).toBe("SBK_IMPORT_SYNTAX");
    expect(importSingboxConfig("[]").issues[0]?.code).toBe("SBK_SCHEMA_TYPE");
  });

  test("keeps unknown fields and reports them", () => {
    const text = '{"outbounds":[{"type":"direct","tag":"a","from_the_future":{"x":[1,null]}}],"__proto__":{"y":1}}';
    const { config, issues } = importSingboxConfig(text);
    expect(JSON.stringify(config)).toBe(text);
    expect(issues.map((issue) => issue.path)).toContain("/outbounds/0/from_the_future");
  });

  test("warns about names that stand twice", () => {
    const { config, issues } = importSingboxConfig('{"log":{"level":"warn","level":"info"}}');
    expect(config?.log?.level).toBe("info");
    expect(issues).toMatchObject([{ code: "SBK_IMPORT_DUPLICATE_KEY", path: "/log/level" }]);
  });

  test("writes names in small letters, also deep inside", () => {
    const { config, ok, changes } = importSingboxConfig({ Inbounds: [{ Type: "mixed", TAG: "in", Listen: "127.0.0.1", listen_port: 1080, Users: [{ Username: "u", PASSWORD: "p" }] }] });
    expect(config as JsonObject).toEqual({ inbounds: [{ type: "mixed", tag: "in", listen: "127.0.0.1", listen_port: 1080, users: [{ username: "u", password: "p" }] }] });
    expect([ok, changes.length]).toEqual([true, 7]);
  });

  test("knows an Xray config", () => {
    expect(importSingboxConfig({ inbounds: [{ protocol: "vless", port: 443, settings: {} }], outbounds: [{ protocol: "freedom" }] }).issues[0]?.code).toBe("SBK_IMPORT_XRAY");
  });

  test("migrates on request only", () => {
    const old = { dns: { servers: [{ address: "1.1.1.1" }] } };
    expect(importSingboxConfig(old)).toMatchObject({ ok: false, config: old, changes: [] });
    expect(importSingboxConfig(old, { migrate: true })).toMatchObject({ ok: true, config: { dns: { servers: [{ type: "udp", server: "1.1.1.1" }] } } });
  });
});
