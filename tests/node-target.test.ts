import { describe, expect, test } from "bun:test";
import { hasErrors } from "../src/core/issues.js";
import { getExcludedInbounds, getManagedInbounds } from "../src/pasarguard/index.js";
import { validateInboundDraft, validateSingboxConfig } from "../src/validate/index.js";
import { nodeCases } from "./fixtures/node.js";

describe("the target pasarguard-node", () => {
  for (const { name, config, excluded, errors } of nodeCases) {
    test(name, () => {
      const issues = validateSingboxConfig(config, { target: "pasarguard-node", excludedInbounds: excluded ?? [] });
      expect([...new Set(issues.filter((issue) => issue.severity === "error").map((issue) => issue.code))]).toEqual([...errors]);
    });
  }

  test("plain sing-box has no flow on inbounds, a node does", () => {
    const inbound = { type: "vless", tag: "in", listen: "::", listen_port: 443, flow: "xtls-rprx-vision", tls: { enabled: true, certificate_path: "/c", key_path: "/k" } };
    expect(validateSingboxConfig({ inbounds: [inbound] }).find((issue) => issue.code === "SBK_SCHEMA_UNKNOWN_FIELD")).toMatchObject({ path: "/inbounds/0/flow", severity: "error" });
    expect(hasErrors(validateInboundDraft(inbound, { target: "pasarguard-node" }))).toBe(false);
  });

  test("who the panel adds users to", () => {
    const config = { inbounds: [{ type: "vless", tag: "b" }, { type: "socks", tag: "s" }, { type: "tuic", tag: "a" }, { type: "hysteria", tag: "h" }], endpoints: [{ type: "wireguard", tag: "wg" }] };
    expect(getExcludedInbounds(config, ["a"])).toEqual(["a", "h", "s", "wg"]);
    expect(getManagedInbounds(config, ["a"])).toEqual(["b"]);
  });
});
