import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:net";
import type { JsonObject, JsonValue, SingboxInboundType } from "../../src/core/types.js";
import { inboundToOutbound, listInboundUsers, uriToOutbound, outboundToUri } from "../../src/exporters/index.js";
import { createDefaultInbound } from "../../src/generators/index.js";
import { getUserLogin, type PanelCredentials } from "../../src/pasarguard/index.js";
import { createPresetInbound, singboxPresets } from "../../src/presets/index.js";
import panel from "../fixtures/panel.json";
import { tls, writeCertificate } from "../fixtures/cases.js";
import { singboxBinary, workDirectory, writeConfig } from "../helpers/singbox.js";

type Json = Record<string, JsonValue | undefined>;

const user = panel.user as PanelCredentials;
const files = { certificatePath: tls.certificate_path as string, keyPath: tls.key_path as string };
const HOST = "127.0.0.1";
/** Only the server knows where this is, so nothing can get there without it. */
const ORIGIN = "origin.test";

/** What node-pro does with an inbound: it adds the user, with `flow` on the user. */
function onNode(inbound: JsonObject): JsonObject {
  const { flow, ...rest } = inbound;
  const login = getUserLogin(inbound, user) ?? {};
  const { username, ...secrets } = login;
  return { ...rest, users: [inbound.type === "naive" ? { username: username ?? "", password: login.password ?? "" } : { name: "a", ...secrets, ...(flow ? { flow } : {}) }] } as JsonObject;
}

/** Fits an inbound to this machine: a certificate, a port, and a REALITY target next to it. */
function local(inbound: JsonObject, port: number, handshake: number): JsonObject {
  const result: Json = { ...inbound, listen: HOST, listen_port: port };
  if (inbound.tls) {
    const { reality, ...outer } = inbound.tls as Json;
    result.tls = (reality ? { ...outer, server_name: "example.com", reality: { ...(reality as Json), handshake: { server: HOST, server_port: handshake } } } : { ...outer, certificate_path: files.certificatePath, key_path: files.keyPath }) as JsonObject;
  }
  if (inbound.type === "shadowtls") result.handshake = { server: HOST, server_port: handshake };
  return result as JsonObject;
}

const plainTypes: readonly SingboxInboundType[] = ["socks", "http", "mixed", "snell", "hysteria", "shadowsocks"];
const cases: (readonly [string, JsonObject, boolean])[] = [
  ...singboxPresets.map(({ id }) => [`preset ${id}`, createPresetInbound(id, { ...files, target: "pasarguard-node" }) as unknown as JsonObject, true] as const),
  ...panel.cases.filter((item) => Object.keys(item.host).length === 0).map((item) => [`panel case ${item.name}`, item.inbound as unknown as JsonObject, true] as const),
  ...plainTypes.map((type) => [`default ${type}`, createDefaultInbound(type, files) as unknown as JsonObject, false] as const),
  ["Hysteria without ALPN", { type: "hysteria", up_mbps: 100, down_mbps: 100, users: [{ name: "a", auth_str: "b" }], tls: { enabled: true, server_name: "example.com" } }, false]
];

/** Below the range the system takes ports for connections from, so that none is taken in between. */
let nextPort = 12_000 + (process.pid % 1000) * 10;

function isFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = createServer();
    server.on("error", () => resolve(false));
    server.listen(port, HOST, () => server.close(() => resolve(true)));
  });
}

async function freePort(): Promise<number> {
  for (;;) {
    nextPort += 1;
    if (await isFree(nextPort)) return nextPort;
  }
}

function waitFor(child: ChildProcess, text: RegExp, name: string): Promise<void> {
  return new Promise((resolve, reject) => {
    let output = "";
    const timer = setTimeout(() => reject(new Error(`${name} did not start: ${output}`)), 15_000);
    for (const stream of [child.stdout, child.stderr]) {
      stream?.on("data", (chunk: Buffer) => {
        output += chunk.toString();
        if (text.test(output)) {
          clearTimeout(timer);
          resolve();
        }
      });
    }
    child.on("exit", (code) => reject(new Error(`${name} ended with ${code}: ${output}`)));
  });
}

const digest = (data: Uint8Array): string => createHash("sha256").update(data).digest("hex");

describe.skipIf(!singboxBinary)("traffic", () => {
  const children: ChildProcess[] = [];
  const proxies = new Map<string, number>();
  let serverLog = "";
  const download = randomBytes(2_000_000);
  const web = Bun.serve({ hostname: HOST, port: 0, fetch: async (request) => (request.method === "POST" ? new Response(digest(await request.bytes())) : new Response(download)) });

  beforeAll(async () => {
    writeCertificate();
    const handshake = await freePort();
    const server: { inbounds: JsonObject[]; outbounds: JsonObject[] } = {
      // REALITY borrows the handshake of this one.
      inbounds: [{ type: "trojan", tag: "target", listen: HOST, listen_port: handshake, users: [{ name: "a", password: "x" }], tls } as JsonObject],
      outbounds: [{ type: "direct", tag: "direct" }]
    };
    const client: { inbounds: JsonObject[]; outbounds: JsonObject[]; rules: JsonObject[] } = { inbounds: [], outbounds: [], rules: [] };
    for (const [index, [name, inbound, managed]] of cases.entries()) {
      const ready = { ...local(inbound, await freePort(), handshake), tag: `in-${index}` };
      const running = managed ? onNode(ready) : ready;
      const login = managed ? getUserLogin(ready, user) : listInboundUsers(ready)[0]?.login;
      const made = inboundToOutbound(ready, login ?? {}, { address: HOST, tag: `out-${index}` });
      if (!made.ok) throw new Error(`${name}: ${JSON.stringify(made.errors)}`);
      let outbound = made.value as unknown as Json;
      // For managed inbounds the outbound takes the way of a share link.
      if (managed) {
        const link = outboundToUri(made.value);
        const back = link.ok ? uriToOutbound(link.value) : link;
        if (!back.ok) throw new Error(`${name}: ${JSON.stringify(back.errors)}`);
        outbound = back.value as unknown as Json;
      }
      const secure = outbound.tls as Json | undefined;
      if (secure && !secure.reality) outbound = { ...outbound, tls: { ...secure, certificate_path: files.certificatePath } as JsonObject };
      const port = await freePort();
      proxies.set(name, port);
      server.inbounds.push(running);
      client.inbounds.push({ type: "mixed", tag: `mixed-${index}`, listen: HOST, listen_port: port });
      client.outbounds.push(outbound as JsonObject);
      client.rules.push({ inbound: `mixed-${index}`, outbound: `out-${index}` });
    }
    const configs = [{ ...server, route: { rules: [{ domain: ORIGIN, outbound: "direct", override_address: HOST }] } }, { inbounds: client.inbounds, outbounds: client.outbounds, route: { rules: client.rules } }];
    await Promise.all(
      configs.map((config, index) => {
        const child = spawn(singboxBinary as string, ["run", "-D", workDirectory, "-c", writeConfig({ log: { level: "info" }, ...config })], { stdio: "pipe" });
        children.push(child);
        if (index === 0) for (const stream of [child.stdout, child.stderr]) stream?.on("data", (chunk: Buffer) => (serverLog += chunk.toString()));
        return waitFor(child, /sing-box started/, index === 0 ? "the server" : "the client");
      })
    );
  }, 60_000);

  afterAll(() => {
    for (const child of children) child.kill("SIGKILL");
    void web.stop(true);
  });

  for (const [index, [name]] of cases.entries()) {
    test(name, async () => {
      const options = { proxy: `http://${HOST}:${proxies.get(name)}`, signal: AbortSignal.timeout(15_000) };
      const url = `http://${ORIGIN}:${web.port}/`;
      const got = await (await fetch(url, options)).bytes();
      expect(digest(got)).toBe(digest(download));
      const upload = randomBytes(1_000_000);
      expect(await (await fetch(url, { ...options, method: "POST", body: upload })).text()).toBe(digest(upload));
      expect(serverLog).toMatch(new RegExp(`\\[in-${index}\\].*connection to ${ORIGIN}:${web.port}`));
    }, 30_000);
  }
});
