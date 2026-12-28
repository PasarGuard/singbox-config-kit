import { describe, expect, test } from "bun:test";
import { checkSingboxConfig, findSingboxBinary, getSingboxVersion } from "../../src/node/index.js";
import { singboxBinary } from "../helpers/singbox.js";

describe.skipIf(!singboxBinary)("checkSingboxConfig", () => {
  test("asks the program", async () => {
    expect(await findSingboxBinary()).toBe(singboxBinary as string);
    expect(await getSingboxVersion()).toMatch(/^1\.\d+\.\d+/);
    expect(await checkSingboxConfig({ outbounds: [{ type: "direct", tag: "direct" }] })).toMatchObject({ ok: true, exitCode: 0 });
    const refused = await checkSingboxConfig({ outbounds: [{ type: "nope" }] } as never);
    expect(refused.ok).toBe(false);
    expect(refused.output).toContain("nope");
    expect(refused.output).not.toContain("\u001b");
  });

  test("says when there is no program", async () => {
    expect(checkSingboxConfig({}, { binaryPath: "/nowhere/sing-box" })).rejects.toThrow();
  });
});
