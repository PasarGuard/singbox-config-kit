import { asObject, joinPointer } from "../core/json.js";
import type { JsonObject } from "../core/types.js";
import { sectionItems } from "../singbox/access.js";
import type { ValidationContext } from "./report.js";

const LINUX = "Linux";

function isSet(value: unknown): boolean {
  return value !== undefined && value !== null && value !== false && value !== "" && value !== 0;
}

/** Settings that make sing-box refuse to start on any other system. */
export function checkPlatform({ config, target, report }: ValidationContext): void {
  const only = (system: string, path: string, name: string): void => {
    if (target === "pasarguard-node") {
      if (system !== LINUX) report.error({ code: "SBK_PLATFORM", category: "compatibility", path, message: `${name} works on ${system} only, and nodes run on Linux.`, suggestion: "Remove it." });
      return;
    }
    const note = { code: "SBK_PLATFORM", category: "compatibility" as const, path, message: `sing-box refuses ${name} on every system but ${system}.` };
    if (system === LINUX) report.info(note);
    else report.warn(note);
  };
  const route = asObject(config.route);
  if (route.override_android_vpn === true) only("Android", "/route/override_android_vpn", "override_android_vpn");
  if (isSet(route.default_mark)) only(LINUX, "/route/default_mark", "default_mark");
  for (const section of ["inbounds", "outbounds", "endpoints"]) {
    for (const [index, item] of sectionItems(config, section)) {
      const names = item.type === "tun" ? ["auto_redirect", "netns"] : ["routing_mark", "bind_address_no_port", "netns"];
      for (const name of names) if (isSet(item[name])) only(LINUX, joinPointer("", section, index, name), name);
      const tls = asObject(item.tls) as JsonObject;
      if (tls.enabled === true) for (const name of ["kernel_tx", "kernel_rx"]) if (tls[name] === true) only(LINUX, joinPointer("", section, index, "tls", name), name);
    }
  }
}
