/** Address parsing with the rules of Go's net/netip, which sing-box uses. */
export type ParsedIp = { readonly version: 4 | 6; readonly bytes: readonly number[]; readonly zone?: string };

function parseIpv4(text: string): number[] | undefined {
  const parts = text.split(".");
  if (parts.length !== 4) return undefined;
  const bytes = parts.map((part) => (/^(0|[1-9]\d{0,2})$/.test(part) ? Number(part) : 256));
  return bytes.every((byte) => byte <= 255) ? bytes : undefined;
}

function parseGroups(text: string): number[] | undefined {
  if (text === "") return [];
  const groups = text.split(":");
  const bytes: number[] = [];
  for (const [index, group] of groups.entries()) {
    if (index === groups.length - 1 && group.includes(".")) {
      const tail = parseIpv4(group);
      if (!tail) return undefined;
      bytes.push(...tail);
    } else {
      if (!/^[0-9a-f]{1,4}$/i.test(group)) return undefined;
      const value = Number.parseInt(group, 16);
      bytes.push(value >> 8, value & 0xff);
    }
  }
  return bytes;
}

export function parseIp(text: string): ParsedIp | undefined {
  if (!text.includes(":")) {
    const bytes = parseIpv4(text);
    return bytes && { version: 4, bytes };
  }
  const percent = text.indexOf("%");
  const zone = percent < 0 ? undefined : text.slice(percent + 1);
  if (zone === "") return undefined;
  const halves = (percent < 0 ? text : text.slice(0, percent)).split("::");
  if (halves.length > 2) return undefined;
  const head = parseGroups(halves[0] ?? "");
  const tail = halves.length === 2 ? parseGroups(halves[1] ?? "") : [];
  if (!head || !tail) return undefined;
  if (halves.length === 2 && (halves[0] ?? "").includes(".")) return undefined;
  const missing = 16 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 2) return undefined;
  const bytes = [...head, ...new Array<number>(missing).fill(0), ...tail];
  return zone === undefined ? { version: 6, bytes } : { version: 6, bytes, zone };
}

export function parseCidr(text: string): (ParsedIp & { readonly bits: number }) | undefined {
  const slash = text.lastIndexOf("/");
  if (slash < 0) return undefined;
  const address = parseIp(text.slice(0, slash));
  const bits = text.slice(slash + 1);
  if (!address || address.zone !== undefined || !/^(0|[1-9]\d{0,2})$/.test(bits)) return undefined;
  return Number(bits) <= address.bytes.length * 8 ? { ...address, bits: Number(bits) } : undefined;
}

export function parseIpPort(text: string): boolean {
  const colon = text.lastIndexOf(":");
  const port = text.slice(colon + 1);
  const host = text.slice(0, colon);
  if (colon < 0 || !/^\d{1,5}$/.test(port) || Number(port) > 65535) return false;
  if (host.startsWith("[")) return host.endsWith("]") && parseIp(host.slice(1, -1))?.version === 6;
  return parseIp(host)?.version === 4;
}

/** Whether all bits after the first `bits` are zero. */
export function isUnspecified(ip: ParsedIp): boolean {
  return ip.bytes.every((byte) => byte === 0);
}
