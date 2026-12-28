import { parseIp, isUnspecified } from "../core/ip.js";
import { asString, joinPointer } from "../core/json.js";
import type { JsonObject } from "../core/types.js";
import { listenTransports, sectionItems } from "../singbox/access.js";
import { DEFAULT_LISTEN, type Transport } from "../singbox/facts.js";
import type { ValidationContext } from "./report.js";

type Listener = { readonly path: string; readonly name: string; readonly transport: Transport; readonly address: string; readonly port: number; readonly scope: string };

function listenersOf(config: JsonObject): Listener[] {
  return ["inbounds", "endpoints", "services"].flatMap((section) =>
    sectionItems(config, section).flatMap(([index, item]) => {
      const port = Number(item.listen_port);
      if (!(port > 0)) return [];
      return listenTransports(item).map((transport) => ({
        path: joinPointer("", section, index, "listen_port"),
        name: asString(item.tag) || `${section}[${index}]`,
        transport,
        // WireGuard has no listen field and takes all addresses.
        address: asString(item.listen) || (section === "endpoints" && item.type !== "openvpn-server" ? "::" : DEFAULT_LISTEN),
        port,
        // Another namespace or interface is another place to listen.
        scope: `${asString(item.netns)}|${asString(item.bind_interface)}`
      }));
    })
  );
}

function overlaps(left: string, right: string): boolean {
  const [a, b] = [parseIp(left), parseIp(right)];
  if (!a || !b) return false;
  if (isUnspecified(a)) return a.version === 6 || b.version === 4 || isUnspecified(b);
  if (isUnspecified(b)) return b.version === 6 || a.version === 4;
  return a.version === b.version && a.zone === b.zone && a.bytes.every((byte, index) => byte === b.bytes[index]);
}

/** Whether two items of a config would open the same port. TCP and UDP are apart. */
export function checkPorts({ config, report }: ValidationContext): void {
  const listeners = listenersOf(config);
  const reported = new Set<string>();
  listeners.forEach((listener, index) => {
    const other = listeners.slice(0, index).find((item) => item.path !== listener.path && item.port === listener.port && item.transport === listener.transport && item.scope === listener.scope && overlaps(item.address, listener.address));
    if (!other || reported.has(listener.path)) return;
    reported.add(listener.path);
    report.error({
      code: "SBK_PORT_CONFLICT",
      path: listener.path,
      message: `${listener.transport.toUpperCase()} port ${listener.port} is already used by "${other.name}".`,
      suggestion: "Choose another port, or another address in listen."
    });
  });
  for (const [index, inbound] of sectionItems(config, "inbounds")) {
    if (listenTransports(inbound).length > 0 && !(Number(inbound.listen_port) > 0)) {
      report.warn({ code: "SBK_PORT_MISSING", path: joinPointer("/inbounds", index, "listen_port"), message: "Without listen_port sing-box takes a random port at every start.", suggestion: "Set listen_port." });
    }
  }
}
