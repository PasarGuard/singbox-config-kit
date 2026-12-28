import { describe, expect, test } from "bun:test";
import { base64ToText } from "../src/core/base64.js";
import type { JsonObject } from "../src/core/types.js";
import { generateClientConfig, generateSubscription, inboundToOutbound, listInboundUsers, outboundToUri, uriToOutbound, type ClientHost } from "../src/exporters/index.js";
import { getUserLogin, type PanelCredentials } from "../src/pasarguard/index.js";
import { createPresetInbound, singboxPresets } from "../src/presets/index.js";
import { validateSingboxConfig } from "../src/validate/index.js";
import panel from "./fixtures/panel.json";

type PanelCase = { name: string; inbound: JsonObject; host: Record<string, unknown>; outbound: JsonObject; link: string };
const cases = panel.cases as unknown as PanelCase[];
const user = panel.user as PanelCredentials;

/** The host of the panel in the words of the kit. */
function hostOf({ name, host }: PanelCase): ClientHost {
  const first = (key: string): string | undefined => (host[key] as string[] | undefined)?.[0];
  const optional = { port: host.port, serverName: first("sni"), host: first("host"), path: host.path, alpn: host.alpn, fingerprint: host.fingerprint, allowInsecure: host.allowinsecure };
  return { address: first("address") ?? "server.example.com", tag: name, ...Object.fromEntries(Object.entries(optional).filter(([, value]) => value !== undefined)) };
}

/** The panel always offers h3 to TUIC inbounds, also to those without ALPN, which refuse it. */
function withoutWrongAlpn(item: PanelCase, outbound: JsonObject): JsonObject {
  const ownTls = item.inbound.tls as JsonObject | undefined;
  if (item.inbound.type !== "tuic" || ownTls?.alpn) return outbound;
  const { alpn, ...tls } = outbound.tls as JsonObject;
  return { ...outbound, tls };
}

function exportCase(item: PanelCase): JsonObject {
  const login = getUserLogin(item.inbound, user);
  if (!login) throw new Error("no login");
  const result = inboundToOutbound(item.inbound, login, hostOf(item));
  if (!result.ok) throw new Error(JSON.stringify(result.errors));
  return result.value as unknown as JsonObject;
}

function read(uri: string): unknown {
  if (uri.startsWith("vmess://")) return JSON.parse(base64ToText(uri.slice(8)) ?? "");
  const [head, tag] = uri.split("#");
  const [body, search = ""] = (head ?? "").split("?");
  return { body, tag, parameters: Object.fromEntries(search.split("&").map((pair) => pair.split("="))) };
}

describe("compared with the panel", () => {
  for (const item of cases) {
    test(`outbound: ${item.name}`, () => {
      const expected = structuredClone(withoutWrongAlpn(item, item.outbound));
      // The panel gives the hash of a certificate to a setting that takes the hash of a public key.
      Reflect.deleteProperty(Object(expected.tls), "certificate_public_key_sha256");
      expect(exportCase(item)).toEqual(expected);
    });

    test(`link: ${item.name}`, () => {
      const result = outboundToUri(exportCase(item));
      if (!result.ok) throw new Error(JSON.stringify(result.errors));
      let link = item.link.replace(/&(pcs|pinSHA256)=\w+/g, "");
      // The panel writes IPv6 addresses without brackets, and leaves the ALPN of HTTP/2 out.
      link = link.replace("@2001:db8::1:", "@[2001:db8::1]:").replace("type=h2&", "alpn=h2&type=h2&");
      if (item.inbound.type === "tuic" && !(item.inbound.tls as JsonObject).alpn) link = link.replace("&alpn=h3", "");
      expect(read(result.value)).toEqual(read(link));
    });

    test(`back from the link of the panel: ${item.name}`, () => {
      const result = uriToOutbound(item.link);
      if (!result.ok) throw new Error(JSON.stringify(result.errors));
      expect(withoutWrongAlpn(item, result.value as unknown as JsonObject)).toEqual(exportCase(item));
    });
  }
});

describe("links", () => {
  const ok = (uri: string): JsonObject => {
    const result = uriToOutbound(uri);
    if (!result.ok) throw new Error(JSON.stringify(result.errors));
    return result.value as unknown as JsonObject;
  };
  const code = (uri: string): string | undefined => {
    const result = uriToOutbound(uri);
    return result.ok ? undefined : result.errors[0]?.code;
  };

  test("reads what other programs write", () => {
    expect(ok("ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#a%20b")).toEqual({ type: "shadowsocks", tag: "a b", server: "1.2.3.4", server_port: 8388, method: "aes-128-gcm", password: "pass" });
    expect(ok("ss://2022-blake3-aes-128-gcm:YWJj%2BZGVm%3D%3D@1.2.3.4:8388")).toMatchObject({ method: "2022-blake3-aes-128-gcm", password: "YWJj+ZGVm==" });
    expect(ok(`ss://${btoa("aes-128-gcm:p@ss:w@1.2.3.4:8388")}#old`)).toMatchObject({ password: "p@ss:w", server: "1.2.3.4", tag: "old" });
    expect(ok("ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp")).toMatchObject({ plugin: "obfs-local", plugin_opts: "obfs=http" });
    expect(ok("hy2://secret@example.com?insecure=1&sni=a.com")).toEqual({ type: "hysteria2", tag: "example.com", server: "example.com", server_port: 443, password: "secret", tls: { enabled: true, server_name: "a.com", insecure: true } });
    expect(ok("hysteria2://user:pw@example.com:443,5000-6000/?sni=a.com")).toMatchObject({ server_port: 443, password: "user:pw", server_ports: ["443:443", "5000:6000"] });
    expect(ok("hy2://pw@[2001:db8::1]:20000-30000/")).toMatchObject({ server: "2001:db8::1", server_port: 20000, server_ports: ["20000:30000"] });
    expect(ok("trojan://pw@example.com:443")).toMatchObject({ tls: { enabled: true } });
    expect(ok("tuic://u:p%3Aw@example.com:443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3")).toMatchObject({ password: "p:w", congestion_control: "bbr", udp_relay_mode: "quic" });
    expect(ok("anytls://pw@example.com")).toMatchObject({ server_port: 443, tls: { enabled: true } });
    expect(ok("socks5://dXNlcjpwYXNz@1.2.3.4:1080")).toMatchObject({ type: "socks", username: "user", password: "pass" });
    expect(ok("https://u:p@example.com")).toMatchObject({ type: "http", server_port: 443, tls: { enabled: true, server_name: "example.com" } });
    expect(ok("vless://id@example.com:80?type=ws&path=%2F%3Fed%3D2560&host=a.com")).toMatchObject({ transport: { type: "ws", path: "/", max_early_data: 2560, headers: { host: ["a.com"] } } });
  });

  test("port ranges of Hysteria2 survive", () => {
    const outbound = { type: "hysteria2", tag: "a", server: "a.com", server_port: 443, server_ports: ["20000:30000", "443:443"], password: "p", tls: { enabled: true, server_name: "a.com" } };
    const link = outboundToUri(outbound);
    expect(link.ok && link.value).toContain("mport=20000-30000%2C443-443");
    expect(link.ok && link.warnings).toEqual([]);
    expect(ok(link.ok ? link.value : "")).toEqual(outbound);
  });

  test("refuses what sing-box cannot do", () => {
    expect(code("nonsense")).toBe("SBK_LINK_SYNTAX");
    expect(code("wireguard://a@b:1")).toBe("SBK_LINK_SCHEME");
    expect(code("constructor://a@b:1")).toBe("SBK_LINK_SCHEME");
    expect(code("vless://id@example.com:443?type=xhttp")).toBe("SBK_LINK_TRANSPORT");
    expect(code("vless://id@example.com:443?type=kcp")).toBe("SBK_LINK_TRANSPORT");
    expect(code("vless://id@example.com:443?encryption=mlkem768x25519plus.native")).toBe("SBK_LINK_ENCRYPTION");
    expect(code("vless://id@example.com:443?security=xtls")).toBe("SBK_LINK_SECURITY");
    expect(code("vless://id@example.com")).toBe("SBK_LINK_ADDRESS");
    expect(code("vless://id@example.com:70000")).toBe("SBK_LINK_ADDRESS");
    expect(code("vless://id@example.com:443#100%")).toBe("SBK_LINK_SYNTAX");
    expect(code("vmess://!!!")).toBe("SBK_LINK_SYNTAX");
    expect(code("ss://@1.2.3.4:1")).toBe("SBK_LINK_LOGIN");
  });

  test("says what is lost", () => {
    const pinned = uriToOutbound(cases.find((item) => item.link.includes("pcs="))?.link ?? "");
    expect(pinned.ok && pinned.warnings.map((issue) => issue.code)).toEqual(["SBK_LINK_UNREAD"]);
    const result = outboundToUri({ type: "trojan", tag: "a", server: "a.com", server_port: 443, password: "p", detour: "other", multiplex: { enabled: true }, tls: { enabled: true, server_name: "a.com" } });
    expect(result.ok && result.warnings.map((issue) => issue.path).sort()).toEqual(["/detour", "/multiplex"]);
    expect(outboundToUri({ type: "wireguard", tag: "a" }).ok).toBe(false);
  });
});

describe("logins and clients", () => {
  test("users of an inbound", () => {
    expect(listInboundUsers({ type: "tuic", users: [{ name: "a", uuid: "u", password: "p" }] })).toEqual([{ name: "a", login: { uuid: "u", password: "p" } }]);
    expect(listInboundUsers({ type: "shadowsocks", method: "aes-128-gcm", password: "p" })).toHaveLength(1);
  });

  test("a Shadowsocks 2022 client with users sends both keys", () => {
    const inbound = { type: "shadowsocks", listen_port: 1, method: "2022-blake3-aes-128-gcm", password: "S" };
    const get = (item: JsonObject, password?: string): unknown => {
      const result = inboundToOutbound(item, password ? { password } : {}, { address: "a" });
      return result.ok ? (result.value as unknown as JsonObject).password : result.errors[0]?.code;
    };
    expect(get(inbound)).toBe("S");
    expect(get(inbound, "U")).toBe("S:U");
    expect(get({ ...inbound, users: [{ name: "a", password: "U" }] })).toBe("SBK_EXPORT_LOGIN");
    expect(get({ ...inbound, method: "aes-128-gcm" }, "U")).toBe("U");
  });

  test("says what is missing", () => {
    const codes = (inbound: JsonObject, host = { address: "a" }): string[] => {
      const result = inboundToOutbound(inbound, {}, host);
      return (result.ok ? result.warnings : result.errors).map((issue) => issue.code);
    };
    expect(codes({ type: "vless" })).toContain("SBK_EXPORT_LOGIN");
    expect(codes({ type: "vless" })).toContain("SBK_EXPORT_PORT");
    expect(codes({ type: "vless" }, { address: "" })).toContain("SBK_EXPORT_ADDRESS");
    expect(codes({ type: "tun" })).toContain("SBK_EXPORT_TYPE");
    expect(getUserLogin({ type: "tuic" }, { vless: { id: "a" } })).toBeUndefined();
  });

  test("client configs are valid, whatever the names", () => {
    const outbounds = singboxPresets.map((preset) => {
      const inbound = createPresetInbound(preset.id) as unknown as JsonObject;
      const result = inboundToOutbound(inbound, getUserLogin(inbound, user) ?? {}, { address: "example.com", tag: "proxy" });
      if (!result.ok) throw new Error(JSON.stringify(result.errors));
      return result.value;
    });
    for (const list of [[], outbounds.slice(0, 1), outbounds]) {
      for (const mode of ["tun", "mixed"] as const) {
        const issues = validateSingboxConfig(generateClientConfig(list, { mode }));
        expect(issues.filter((issue) => issue.severity === "error")).toEqual([]);
      }
    }
    const text = generateSubscription(outbounds, "links-base64");
    expect(text.ok && base64ToText(text.value)?.split("\n")).toHaveLength(outbounds.length);
  });
});
