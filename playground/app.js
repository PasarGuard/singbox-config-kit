import * as kit from "./kit.js";
import { html, render, useEffect, useLayoutEffect, useRef, useState } from "./preact.js";
import { adviceOf, Choice, CopyButton, Fields, Form, getIn, Icon, IconButton, isObject, Issues, JsonInput, pointer, setIn, store, TARGET, toList } from "./fields.js";
import { openConfig, presetNotes, sampleUser, savedConfig } from "./sample.js";

const DOCS = "https://sing-box.sagernet.org/configuration/";
const DEFINITIONS = { log: "LogOptions", route: "RouteOptions", dns: "DNS" };
const GROUPS = ["urltest", "selector"];

/** The lists of a config. Balancers are outbounds too, so that list shows its part of them. */
const LISTS = {
  inbound: { base: ["inbounds"], add: "Add inbound", edit: "Edit inbound", empty: "No inbounds yet. Add one so that users can connect." },
  outbound: { base: ["outbounds"], has: (entry) => !GROUPS.includes(entry.type), add: "Add outbound", edit: "Edit outbound", empty: "No outbounds. sing-box then connects directly." },
  balancer: { base: ["outbounds"], has: (entry) => GROUPS.includes(entry.type), add: "Add balancer", edit: "Edit balancer", empty: "No balancers. One picks between several outbounds." },
  endpoint: { base: ["endpoints"], add: "Add endpoint", edit: "Edit endpoint", empty: "No endpoints. WireGuard, OpenVPN and similar tunnels go here." },
  rule: { base: ["route", "rules"], add: "Add routing rule", edit: "Edit routing rule", empty: "No rules. All traffic takes the default outbound." },
  ruleset: { base: ["route", "rule_set"], add: "Add rule set", edit: "Edit rule set", empty: "No rule sets. They are lists of domains or addresses that rules can use." },
  dnsserver: { base: ["dns", "servers"], add: "Add server", edit: "Edit DNS server", empty: "No DNS servers. sing-box uses the one of the system." },
  dnsrule: { base: ["dns", "rules"], add: "Add rule", edit: "Edit DNS rule", empty: "No DNS rules. The default server answers everything." }
};
for (const [kind, list] of Object.entries(LISTS)) list.kind = kind;
const isRuleKind = (kind) => kind === "rule" || kind === "dnsrule";

const TABS = [
  { id: "inbounds", label: "Inbounds", icon: "arrow-down-to-line", about: "Inbound listeners and protocols", docs: "inbound/", list: "inbound" },
  { id: "outbounds", label: "Outbounds", icon: "arrow-up-from-line", about: "Outbound connections and upstreams", docs: "outbound/", list: "outbound" },
  { id: "routing", label: "Routing", icon: "waypoints", about: "Traffic rules and routing", docs: "route/rule/", list: "rule", settings: "route" },
  { id: "balancers", label: "Balancers", icon: "scale", about: "Groups of outbounds: the fastest, or one you choose", docs: "outbound/urltest/", list: "balancer" },
  { id: "dns", label: "DNS", icon: "globe", about: "DNS resolver and server config", docs: "dns/", settings: "dns", lists: ["dnsserver", "dnsrule"] },
  { id: "rulesets", label: "Rule Sets", icon: "database", about: "Lists of domains and addresses for rules", docs: "rule-set/", list: "ruleset" },
  { id: "endpoints", label: "Endpoints", icon: "cable", about: "WireGuard, OpenVPN and similar tunnels", docs: "endpoint/", list: "endpoint" },
  { id: "log", label: "Log", icon: "scroll-text", about: "How much sing-box writes down", docs: "log/", settings: "log" },
  { id: "advanced", label: "Advanced", icon: "braces", about: "JSON editing and diagnostics", docs: "" }
];
const kindsOf = (tab) => tab.lists ?? (tab.list ? [tab.list] : []);

// State. One object, changed by the functions below, drawn from the top each time.
const state = { config: openConfig, saved: savedConfig, past: [], future: [], tab: "inbounds", view: "list", name: "sing-box main", sync: true, search: {}, edit: undefined, dialog: undefined, confirm: undefined, menu: undefined, toast: undefined, address: "vpn.example.com", part: "all", diff: false };
const CONTROL = "input, select, textarea, button:not([aria-label^='Remove'])";
const SMALL = matchMedia("(max-width: 760px)");
let lastEdit = { key: "", at: 0 };
let toastTimer;

/** While a dialog is open, the form shows and changes its draft. The page behind it stays as it was. */
function draw() {
  store.config = state.edit?.config ?? state.config;
  store.issues = kit.analyzeConfig(store.config, TARGET);
  state.issues = state.edit ? state.issues ?? [] : store.issues;
  const root = document.getElementById("app");
  root.querySelector(".boot")?.remove();
  render(html`<${App} />`, root);
}
const update = (change) => { Object.assign(state, change); draw(); };

function commit(config, key = "") {
  const now = Date.now();
  // Typing in one field is one step to undo.
  const joined = key !== "" && key === lastEdit.key && now - lastEdit.at < 1200;
  lastEdit = { key, at: now };
  update({ config, future: [], past: joined ? state.past : [...state.past.slice(-99), state.config] });
}
const step = (from, to) => {
  if (state[from].length === 0) return;
  const config = state[from].at(-1);
  lastEdit = { key: "", at: 0 };
  update({ config, toast: undefined, [from]: state[from].slice(0, -1), [to]: [...state[to], state.config] });
};
const undo = () => step("past", "future");
const redo = () => step("future", "past");

function toast(text, canUndo) {
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => update({ toast: undefined }), 6000);
  update({ toast: { text, canUndo } });
}

/** Where a tag is used, so that a new name reaches every place. */
const REFERENCES = {
  inbounds: (keys) => keys.at(-1) === "inbound" || (keys.at(-1) === "detour" && keys[0] === "inbounds"),
  outbounds: (keys) => ["outbound", "outbounds"].includes(keys.at(-1)) || (keys.at(-1) === "detour" && keys[0] !== "inbounds") || (keys.at(-1) === "default" && keys[0] === "outbounds") || keys.join() === "route,final",
  servers: (keys) => (keys.at(-1) === "server" && (keys.includes("domain_resolver") || keys.includes("default_domain_resolver") || (keys[0] === "dns" && keys[1] === "rules"))) || ["domain_resolver", "default_domain_resolver"].includes(keys.at(-1)) || keys.join() === "dns,final",
  rule_set: (keys) => keys.at(-1) === "rule_set"
};
function renameTag(config, list, before, after) {
  const uses = REFERENCES[list === "endpoints" ? "outbounds" : list];
  if (!uses || !before || !after) return config;
  const walk = (value, keys) => {
    if (Array.isArray(value)) return value.map((item) => (typeof item === "string" ? (uses(keys) && item === before ? after : item) : walk(item, keys)));
    if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, walk(item, [...keys, key])]));
    return typeof value === "string" && uses(keys) && value === before ? after : value;
  };
  return walk(config, []);
}


/** Changes what is open: the draft of the dialog, or else the config. */
const write = (config, key) => (state.edit ? update({ edit: { ...state.edit, config } }) : commit(config, key));
store.change = (path, value) => {
  let config = setIn(store.config, path, value);
  if (path.at(-1) === "tag" && typeof path.at(-2) === "number" && path.length <= 4 && !state.edit?.isNew) {
    const before = getIn(store.config, path);
    if (getIn(store.config, path.slice(0, -2)).filter((item) => item.tag === before).length === 1) config = renameTag(config, path.at(-3), before, value);
  }
  write(config, pointer(path));
};
store.replace = (path, value) => write(setIn(store.config, path, value));
store.reveal = (at, on = true) => {
  store.shown = { ...store.shown, [at]: on };
  draw();
  if (on) requestAnimationFrame(() => document.querySelector(`[data-path="${CSS.escape(at)}"]`)?.querySelector(CONTROL)?.focus());
};
store.toast = toast;

// Entries

const typeOf = (kind, entry) => entry?.type ?? (kind === "dnsserver" ? "udp" : "");
function formOf(kind, entry, path) {
  try {
    if (kind === "inbound") return kit.getInboundFormMetadata(entry.type, TARGET);
    if (kind === "outbound") return kit.getOutboundFormMetadata(entry.type, TARGET);
    if (kind === "endpoint") return kit.getEndpointFormMetadata(entry.type, TARGET);
    if (kind === "dnsserver") return { ...kit.getDnsServerFormMetadata(entry.type, TARGET), label: DNS_NAMES[entry.type] ?? "Server" };
    if (kind === "rule" || kind === "dnsrule") return ruleForm(kind === "rule" ? kit.getRouteRuleFormMetadata(TARGET) : kit.getDnsRuleFormMetadata(TARGET));
    if (kind === "ruleset") return { label: "Rule set", groups: [{ id: "ruleset", label: "Rule set", fields: kit.getDefinitionFields("RuleSet") }] };
    const lists = new Set(["rules", "rule_set", "servers"]);
    return { label: "", groups: [{ id: "settings", label: "", fields: kit.getDefinitionFields(DEFINITIONS[path[0]]).filter((field) => !lists.has(field.name)) }] };
  } catch {
    return undefined;
  }
}

/** A rule reads as a sentence: when this, then that. */
function ruleForm(form) {
  const [general, action] = ["general", "action"].map((id) => form.groups.find((group) => group.id === id));
  const conditions = form.groups.filter((group) => group !== general && group !== action);
  return { ...form, groups: [
    { id: "when", label: "When", fields: conditions.flatMap((group) => group.fields), sections: conditions.map((group) => [group.label, group.fields.map((field) => field.name)]) },
    { ...action, label: "Then" },
    { ...general, label: "Combine", advanced: true }
  ] };
}

const ACTIONS = { reject: "Block", sniff: "Detect protocol", "hijack-dns": "Answer DNS", resolve: "Look up address", "route-options": "Set options", bypass: "Bypass", predefined: "Fixed answer" };

function conditionsOf(rule) {
  const text = kit.describeConditions(rule);
  return text === "" || /^everything$/i.test(text) ? "All traffic" : text.charAt(0).toUpperCase() + text.slice(1).replace(/^p is private/, "P is private").replace(/^(rotocol is )(dns|quic|http|tls)\b/, (_, start, name) => start + name.toUpperCase());
}


const NETWORK = { ws: "WebSocket", grpc: "gRPC", httpupgrade: "HTTPUpgrade", http: "HTTP", quic: "QUIC" };
const securityOf = (entry) => (entry.tls?.enabled ? (entry.tls.reality?.enabled ? "REALITY" : "TLS") : undefined);
/** TCP, UDP or both. The same port can serve one inbound of each. */
const networkOf = (path) => /\(((?:TCP|UDP)(?: and (?:TCP|UDP))?)\)/.exec(kit.explainConfig(state.config).find((item) => item.path === pointer(path))?.detail ?? "")?.[1]?.replace(" and ", " + ");
const Port = ({ entry, path }) => entry.listen_port ? html`<span class="port">${entry.listen_port}<small>${networkOf(path)}</small></span>` : undefined;
const Result = ({ rule }) => html`<span class=${rule.action === "reject" ? "stop" : ""}>${(rule.action ?? "route") === "route" ? "Route" : ACTIONS[rule.action] ?? rule.action}</span>`;
const Tag = ({ entry }) => toList(entry.tag)[0] ?? "Without a tag";
const TARGETS = { remote: "url", local: "path" };

const COLUMNS = {
  inbound: [["Tag", Tag], ["Protocol", ({ entry }) => kit.getTypeName(entry.type)], ["Port", Port], ["Transport", ({ entry }) => NETWORK[entry.transport?.type]], ["Security", ({ entry }) => securityOf(entry)]],
  outbound: [["Tag", Tag], ["Protocol", ({ entry }) => kit.getTypeName(entry.type)], ["Server", ({ entry }) => entry.server && `${entry.server}${entry.server_port ? `:${entry.server_port}` : ""}`], ["Security", ({ entry }) => securityOf(entry)]],
  balancer: [["Tag", Tag], ["Outbounds", ({ entry }) => toList(entry.outbounds).join(", ")], ["Strategy", ({ entry }) => (entry.type === "urltest" ? "Fastest" : "Chosen by hand")], ["Check every", ({ entry }) => entry.interval]],
  endpoint: [["Tag", Tag], ["Protocol", ({ entry }) => kit.getTypeName(entry.type)], ["Port", Port]],
  rule: [["Domain / rule", ({ entry }) => conditionsOf(entry), "wide"], ["Action", ({ entry }) => html`<${Result} rule=${entry} />`], ["Outbound", ({ entry }) => entry.outbound]],
  ruleset: [["Tag", Tag], ["Source", ({ entry }) => SOURCES[entry.type ?? "inline"]], ["Location", ({ entry }) => entry[TARGETS[entry.type]]]],
  dnsserver: [["Tag", Tag], ["Type", ({ entry }) => DNS_NAMES[typeOf("dnsserver", entry)] ?? entry.type], ["Address", ({ entry }) => entry.server]],
  dnsrule: [["Domain / rule", ({ entry }) => conditionsOf(entry), "wide"], ["Action", ({ entry }) => html`<${Result} rule=${entry} />`], ["Server", ({ entry }) => entry.server]]
};
const SOURCES = { remote: "Link", local: "File on the server", inline: "Written here" };
const entriesOf = (list, config = state.config) => toList(getIn(config, list.base)).map((entry, index) => ({ entry, index, path: [...list.base, index] })).filter(({ entry }) => !list.has || list.has(entry));

const levelOf = (issues) => (issues.some((issue) => issue.severity === "error") ? "error" : issues.some((issue) => issue.severity === "warning") ? "warning" : undefined);
const worst = (path) => { const at = pointer(path); return levelOf(state.issues.filter((issue) => issue.path === at || issue.path.startsWith(`${at}/`))); };
const Mark = ({ level }) => level && html`<span class=${`mark ${level}`} role="img" aria-label=${level === "error" ? "Has an error" : "Has a warning"}><${Icon} name=${level === "error" ? "circle-alert" : "triangle-alert"} size=${15} /></span>`;

function openTab(id) {
  if (location.hash.slice(1) !== id) history.replaceState(null, "", `#${id}`);
  update({ tab: id, menu: undefined });
}
const freshTag = (tag, base, config = state.config) => kit.freeTag(tag, [...toList(getIn(config, base)), ...(base[0] === "outbounds" || base[0] === "inbounds" ? toList(config.endpoints) : [])].map((item) => item.tag ?? ""));

// The dialog of one entry

function openEntry(kind, index) {
  store.shown = {};
  update({ menu: undefined, edit: { kind, path: [...LISTS[kind].base, index], config: state.config, before: state.config } });
}
function openNew(kind) {
  store.shown = {};
  const base = LISTS[kind].base;
  const template = templatesOf(kind)[0];
  const entry = template ? template[3]() : createEntry(kind, typesOf(kind)[0][0]);
  const config = setIn(state.config, base, [...toList(getIn(state.config, base)), entry]);
  update({ edit: { kind, path: [...base, toList(getIn(state.config, base)).length], config, before: config, isNew: true, template: template?.[0] ?? "", auto: entry.tag, autoPort: entry.listen_port } });
}
function closeEntry() {
  if (kit.diffConfigs(state.edit.before, state.edit.config).length === 0) return update({ edit: undefined });
  update({ confirm: { title: "Discard changes?", text: "You have unsaved edits. Leave without saving?", action: "Discard", run: () => update({ edit: undefined }) } });
}
function applyEntry() {
  const { config, isNew, path } = state.edit;
  const changed = isNew || kit.diffConfigs(state.config, config).length > 0;
  state.edit = undefined;
  if (!changed) return draw();
  commit(config);
  if (isNew) requestAnimationFrame(() => document.querySelector(`[data-row="${CSS.escape(pointer(path))}"]`)?.scrollIntoView({ block: "nearest" }));
}

function removeEntries(list, indexes) {
  const gone = indexes.map((index) => getIn(state.config, [...list.base, index]));
  const what = gone.length > 1 ? `${gone.length} entries` : toList(gone[0].tag)[0] ?? "the rule";
  update({ menu: undefined, confirm: { title: `Remove ${what}?`, text: gone.length > 1 ? "They will be dropped from the configuration." : "It will be dropped from the configuration.", action: "Remove", danger: true, run: () => {
    commit(setIn(state.config, list.base, getIn(state.config, list.base).filter((_, index) => !indexes.includes(index))));
    toast(`Removed ${what}.`, true);
  } } });
}
function moveEntry(base, from, to) {
  const list = [...getIn(state.config, base)];
  if (to < 0 || to >= list.length || from === to) return;
  list.splice(to, 0, ...list.splice(from, 1));
  commit(setIn(state.config, base, list));
}
function duplicate({ base }, index) {
  const entry = structuredClone(getIn(state.config, [...base, index]));
  if (entry.tag) entry.tag = freshTag(toList(entry.tag)[0], base);
  if (base[0] === "inbounds" && entry.listen_port) entry.listen_port = kit.freePort(state.config, entry.listen_port + 1, ["tcp", "udp"]);
  state.menu = undefined;
  commit(setIn(state.config, base, getIn(state.config, base).toSpliced(index + 1, 0, entry)));
}

/** Opens the place an issue is about. */
function openIssue(issue) {
  const keys = kit.parsePointer ? kit.parsePointer(issue.path) : issue.path.split("/").slice(1).map((key) => key.replace(/~1/g, "/").replace(/~0/g, "~"));
  const path = keys.map((key) => (/^\d+$/.test(key) ? Number(key) : key));
  const list = Object.values(LISTS).find(({ base, has }) => typeof path[base.length] === "number" && base.every((key, index) => key === path[index]) && (!has || has(getIn(state.config, path.slice(0, base.length + 1)) ?? {})));
  const tab = TABS.find((item) => (list ? kindsOf(item).includes(list.kind) : item.settings === path[0])) ?? TABS.at(-1);
  openTab(tab.id);
  if (list) openEntry(list.kind, path[list.base.length]);
  requestAnimationFrame(() => {
    for (let size = path.length; size > (list ? list.base.length + 1 : 1); size -= 1) {
      const target = document.querySelector(`[data-path="${CSS.escape(pointer(path.slice(0, size)))}"]`);
      if (!target) continue;
      target.closest("details")?.setAttribute("open", "");
      target.scrollIntoView({ block: "center" });
      target.classList.add("found");
      setTimeout(() => target.classList.remove("found"), 1600);
      target.querySelector(CONTROL)?.focus({ preventScroll: true });
      return;
    }
  });
}

const DNS_NAMES = { udp: "Plain UDP", tcp: "Plain TCP", https: "DNS over HTTPS", tls: "DNS over TLS", h3: "DNS over HTTP/3", quic: "DNS over QUIC", local: "System DNS", hosts: "Hosts file", fakeip: "Fake IP", dhcp: "From DHCP", tailscale: "Tailscale" };
const MANAGED = ["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "naive"];
const named = (types, group) => types.map((type) => [type, kit.getTypeName(type), group]);
function typesOf(kind) {
  if (kind === "inbound") return [...named(MANAGED, "Users from the panel"), ...named(["mixed", "socks", "http", "shadowtls", "hysteria", "snell", "direct", "cloudflared", "tun", "redirect", "tproxy"], "Without panel users")];
  if (kind === "outbound") return named(["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "naive", "hysteria", "shadowtls", "snell", "socks", "http", "ssh", "tor", "direct", "block"]);
  if (kind === "balancer") return [["urltest", "Fastest"], ["selector", "Chosen by hand"]];
  if (kind === "endpoint") return named(["wireguard", "tailscale", "openvpn-server", "openvpn-client", "openconnect"]);
  if (kind === "dnsserver") return ["udp", "https", "tls", "h3", "quic", "tcp", "local", "hosts", "fakeip", "dhcp", "tailscale"].map((type) => [type, DNS_NAMES[type]]);
  if (kind === "ruleset") return Object.entries(SOURCES);
  return [];
}
const TYPE_LABEL = { balancer: "Strategy", dnsserver: "Type", ruleset: "Source" };
function createEntry(kind, type) {
  const { base } = LISTS[kind];
  const free = (entry) => (entry.listen_port ? { ...entry, listen_port: kit.freePort(state.config, entry.listen_port, ["tcp", "udp"]) } : entry);
  if (kind === "inbound") return free(kit.createDefaultInbound(type, { ...TARGET, tag: freshTag(type, base) }));
  if (kind === "endpoint") return free(kit.createDefaultEndpoint(type, { tag: freshTag(type, base) }));
  if (kind === "dnsserver") return kit.createDefaultDnsServer(type, freshTag(`dns-${type}`, base));
  if (kind === "ruleset") return { type, tag: freshTag("rule-set", base), ...{ remote: { format: "binary", url: "https://example.com/list.srs" }, local: { format: "binary", path: "/etc/sing-box/list.srs" }, inline: { rules: [{ domain_suffix: ["example.com"] }] } }[type] };
  const members = toList(state.config.outbounds).filter((item) => ![...GROUPS, "block"].includes(item.type)).map((item) => item.tag).slice(0, 2);
  return kit.createDefaultOutbound(type, { tag: freshTag(kind === "balancer" ? "balancer" : ["direct", "block"].includes(type) ? type : `${type}-out`, base), members });
}
/** Starting points: id, name, what it is for, and how to make it. */
function templatesOf(kind) {
  if (kind === "inbound") return kit.singboxPresets.map((preset) => [preset.id, preset.label, presetNotes[preset.id], () => ({ ...kit.addInbound(state.config, preset.id, TARGET).inbounds.at(-1), tag: freshTag(preset.id, ["inbounds"]) })]);
  const outbound = state.config.outbounds?.[0]?.tag ?? "direct";
  const server = state.config.dns?.servers?.[0]?.tag ?? "";
  const rules = { rule: [["route", "Send to an outbound", "Domains, addresses or ports take a certain way out.", { domain_suffix: ["example.com"], action: "route", outbound }], ["block", "Block", "Refuse what matches.", { domain_suffix: ["example.com"], action: "reject" }], ["private", "Block private networks", "Keep users away from the local services of the server.", { ip_is_private: true, action: "reject" }], ["sniff", "Detect protocol", "Finds the domain, so that rules after it can use it.", { action: "sniff" }], ["dns", "Answer DNS", "Lets sing-box answer the DNS requests of users.", { protocol: "dns", action: "hijack-dns" }], ["resolve", "Look up address", "Turns the domain into an address for the rules after it.", { action: "resolve" }]],
    dnsrule: [["route", "Ask a certain server", "For the domains you name.", { domain_suffix: ["example.com"], action: "route", server }], ["block", "Refuse", "No answer for the domains you name.", { domain_suffix: ["example.com"], action: "reject" }]] }[kind] ?? [];
  return rules.map(([id, name, note, rule]) => [id, name, note, () => rule]);
}

function EntryDialog() {
  const { kind, path, isNew, template } = state.edit;
  const list = LISTS[kind];
  const entry = getIn(state.edit.config, path);
  const kept = useRef({});
  const [link, setLink] = useState("");
  const formKind = kind === "balancer" ? "outbound" : kind;
  const type = kind === "ruleset" ? entry.type ?? "inline" : typeOf(kind, entry);
  const form = formOf(formKind, { ...entry, type }, path);
  const templates = isNew ? templatesOf(kind) : [];
  const chosen = templates.find(([id]) => id === template);
  const put = (next, more) => update({ edit: { ...state.edit, config: setIn(state.edit.config, path, next), ...more } });
  const choose = (next) => {
    kept.current[type] = entry;
    const fresh = kept.current[next] ?? createEntry(kind, next);
    // Name, address and port stay when only the protocol changes. A name made from the old protocol does not.
    const own = !isNew || entry.tag !== state.edit.auto;
    put({ ...fresh, tag: own ? entry.tag : fresh.tag, ...(fresh.listen_port && entry.listen_port && !(isNew && entry.listen_port === state.edit.autoPort) ? { listen: entry.listen, listen_port: entry.listen_port } : {}), ...(fresh.server !== undefined && entry.server ? { server: entry.server } : {}) }, { template: "", auto: own ? state.edit.auto : fresh.tag, autoPort: fresh.listen_port });
  };
  const types = typesOf(kind);
  const known = types.some(([id]) => id === type) ? types : [...types, [type, type]];
  const beside = types.length > 0 && html`<${Choice} id="entry-type" label=${TYPE_LABEL[kind] ?? "Protocol"} value=${type} options=${known} onChange=${choose} />`;
  const read = link.trim() === "" ? undefined : kit.uriToOutbound(link.trim());
  const docs = form?.groups?.find((group) => group.id === "protocol")?.docs ?? form?.groups?.find((group) => group.docs)?.docs;
  return html`<${Dialog} title=${isNew ? list.add : list.edit} icon=${isNew ? "plus" : "pencil"} docs=${docs} onAsk=${closeEntry} wide
    footer=${html`<button type="button" class="quiet" onClick=${closeEntry}>Cancel</button><button type="button" class="main" onClick=${applyEntry}>${isNew ? "Add to list" : "Modify"}</button>`}>
    ${templates.length > 0 && html`<${Choice} id="template" label="Start from" wide value=${template} options=${[...(chosen ? [] : [["", "Your own settings"]]), ...templates.map(([id, name]) => [id, name])]} onChange=${(id) => { store.shown = {}; const next = templates.find((item) => item[0] === id)[3](); put(next, { template: id, auto: next.tag, autoPort: next.listen_port }); }}>${chosen && html`<p class="hint">${chosen[2]}</p>`}</${Choice}>`}
    ${kind === "outbound" && isNew && html`<form class="paste" onSubmit=${(event) => { event.preventDefault(); if (read?.ok) { store.shown = {}; put({ ...read.value, tag: freshTag(read.value.tag || read.value.type, list.base) }); setLink(""); } }}>
      <div class="field wide"><div class="label"><label for="link">Fill in from a share link</label></div><div class="row"><div class="input"><input id="link" value=${link} placeholder="vless://, trojan://, ss://, hysteria2://" spellcheck=${false} autocapitalize="off" autocomplete="off" onInput=${(event) => setLink(event.target.value)} /></div><button type="submit" class="quiet" disabled=${!read?.ok}>Fill in</button></div>
      ${read && !read.ok && html`<p class="note error"><${Icon} name="circle-alert" size=${14} /><span>${read.errors[0].message}</span></p>`}</div></form>`}
    <${Issues} path=${path} deep=${!form} />
    ${form ? html`<${Form} key=${type + template} form=${form} entry=${entry} path=${path} kind=${formKind} beside=${beside} />` : html`${beside}<${JsonInput} id="entry-json" rows=${16} value=${entry} onChange=${(value) => isObject(value) && store.change(path, value)} />`}
  </${Dialog}>`;
}

// Tables

function Table({ kind, title }) {
  const list = LISTS[kind];
  const columns = COLUMNS[kind];
  const root = useRef();
  const [picked, setPicked] = useState([]);
  const [open, setOpen] = useState();
  const [drag, setDrag] = useState();
  const source = getIn(state.config, list.base);
  useEffect(() => { setPicked([]); setOpen(undefined); }, [source]);
  const all = entriesOf(list);
  const query = (state.search[kind] ?? "").toLowerCase();
  const shown = all.filter(({ entry }) => query === "" || JSON.stringify(entry).toLowerCase().includes(query) || (isRuleKind(kind) && conditionsOf(entry).toLowerCase().includes(query)));
  const locked = query !== "";
  const isPicked = (index) => picked.includes(index);
  const grid = state.view === "grid";
  const cells = (item) => columns.map(([, Cell]) => (Cell === Tag ? Tag(item) : Cell(item)));
  const target = (event) => Number(document.elementFromPoint(event.clientX, event.clientY)?.closest(`[data-list="${kind}"] [data-index]`)?.dataset.index ?? NaN);
  const grip = ({ index }) => html`<button type="button" class="grip" disabled=${locked} aria-label="Drag to reorder, or use the arrow keys" title="Drag to reorder"
    onClick=${(event) => event.stopPropagation()}
    onPointerDown=${(event) => { event.currentTarget.setPointerCapture(event.pointerId); setDrag({ from: index, to: index }); }}
    onPointerMove=${(event) => { const to = drag && target(event); if (drag && Number.isInteger(to) && to !== drag.to) setDrag({ ...drag, to }); }}
    onPointerUp=${() => { if (drag) moveEntry(list.base, drag.from, drag.to); setDrag(undefined); }}
    onPointerCancel=${() => setDrag(undefined)}
    onKeyDown=${(event) => {
      const by = { ArrowUp: -1, ArrowDown: 1 }[event.key];
      if (!by) return;
      event.preventDefault();
      const next = all[all.findIndex((item) => item.index === index) + by];
      if (!next) return;
      moveEntry(list.base, index, next.index);
      requestAnimationFrame(() => root.current?.querySelector(`[data-index="${next.index}"] .grip`)?.focus());
    }}><${Icon} name="grip-vertical" size=${18} /></button>`;
  const box = (index) => html`<input type="checkbox" class="box" aria-label="Select" checked=${isPicked(index)} onClick=${(event) => event.stopPropagation()} onChange=${() => setPicked(isPicked(index) ? picked.filter((item) => item !== index) : [...picked, index])} />`;
  const menu = ({ index }) => html`<${IconButton} icon="ellipsis-vertical" label="Actions" aria-haspopup="menu" onClick=${(event) => { event.stopPropagation(); const at = event.currentTarget.getBoundingClientRect(); update({ menu: { kind, index, right: innerWidth - at.right, top: at.bottom + 4, above: innerHeight - at.top + 4 } }); }} />`;
  const mover = (index) => (drag && drag.from !== drag.to && drag.to === index ? (drag.from < drag.to ? " after" : " before") : "") + (drag?.from === index && drag.from !== drag.to ? " moving" : "");
  const everything = shown.length > 0 && shown.every(({ index }) => isPicked(index));
  return html`<div class="table" data-list=${kind} ref=${root}>
    <div class="toolbar">
      <label class="search"><${Icon} name="search" /><input type="search" placeholder="Search" aria-label=${title ? `Search ${title.toLowerCase()}` : "Search"} value=${state.search[kind] ?? ""} onInput=${(event) => update({ search: { ...state.search, [kind]: event.target.value } })} /></label>
      <div class="view" role="group" aria-label="View"><button type="button" aria-pressed=${grid} aria-label="Grid" title="Grid" onClick=${() => update({ view: "grid" })}><${Icon} name="layout-grid" /></button><button type="button" aria-pressed=${!grid} aria-label="List" title="List" onClick=${() => update({ view: "list" })}><${Icon} name="list" /></button></div>
    </div>
    ${picked.length > 0 && html`<div class="bulk"><span>${picked.length} selected</span><button type="button" class="quiet" onClick=${() => setPicked([])}>Clear</button><button type="button" class="quiet danger" onClick=${() => removeEntries(list, picked)}><${Icon} name="trash-2" />Delete</button></div>`}
    ${shown.length === 0 ? html`<p class="blank">${all.length > 0 ? "No results match your search." : list.empty}</p>` : grid ? html`<div class="cards">${shown.map((item, at) => { const [first, ...rest] = cells(item); return html`<div class=${`card${isPicked(item.index) ? " picked" : ""}${mover(item.index)}`} key=${item.index} data-index=${item.index} data-row=${pointer(item.path)} onClick=${() => openEntry(kind, item.index)}>
        ${grip(item)}<div class="facts"><button type="button" class="open">${first}<${Mark} level=${worst(item.path)} /></button><p># ${at + 1}</p>${rest.map((value, index) => value && html`<p key=${index}><b>${columns[index + 1][0]}</b> ${value}</p>`)}</div>${menu(item)}</div>`; })}</div>` : html`<div class="rows" style=${`--cols: ${columns.map(([, , wide]) => (wide ? "minmax(0, 2fr)" : "minmax(0, 1fr)")).join(" ")}`}>
      <div class="line head"><span></span><input type="checkbox" class="box" aria-label="Select all" checked=${everything} onChange=${() => setPicked(everything ? [] : shown.map(({ index }) => index))} /><span>#</span>${columns.map(([name], index) => html`<span key=${name} class=${index > 0 ? "more" : ""}>${name}</span>`)}<span></span></div>
      ${shown.map((item, at) => { const values = cells(item); return html`<div class=${`line item${isPicked(item.index) ? " picked" : ""}${mover(item.index)}`} key=${item.index} data-index=${item.index} data-row=${pointer(item.path)} onClick=${() => openEntry(kind, item.index)}>
        ${grip(item)}${box(item.index)}<span class="number">${at + 1}</span>
        ${values.map((value, index) => html`<span key=${index} class=${index > 0 ? "more" : ""}>${index === 0 ? html`<button type="button" class="open">${value}</button><${Mark} level=${worst(item.path)} />` : value || "—"}</span>`)}
        <span class="end">${menu(item)}${SMALL.matches && html`<button type="button" class="icon unfold" aria-expanded=${open === item.index} aria-label="Details" onClick=${(event) => { event.stopPropagation(); setOpen(open === item.index ? undefined : item.index); }}><${Icon} name="chevron-down" /></button>`}</span>
        ${SMALL.matches && open === item.index && html`<dl>${values.slice(1).map((value, index) => html`<div key=${index}><dt>${columns[index + 1][0]}</dt><dd>${value || "—"}</dd></div>`)}</dl>`}
      </div>`; })}</div>`}
  </div>`;
}

function Menu() {
  const { kind, index, right, top, above } = state.menu;
  const list = LISTS[kind];
  const ref = useRef();
  const [up, setUp] = useState(false);
  useLayoutEffect(() => {
    const opener = document.activeElement;
    if (top + ref.current.offsetHeight > innerHeight - 8) setUp(true);
    ref.current.querySelector("button").focus();
    const leave = (event) => { if (!ref.current?.contains(event.target)) update({ menu: undefined }); };
    const close = () => update({ menu: undefined });
    addEventListener("pointerdown", leave, true);
    addEventListener("resize", close);
    document.querySelector("main").addEventListener("scroll", close);
    return () => { removeEventListener("pointerdown", leave, true); removeEventListener("resize", close); document.querySelector("main")?.removeEventListener("scroll", close); if (!document.querySelector("dialog[open]")) opener?.focus?.(); };
  }, []);
  const item = (icon, label, run, danger) => html`<button type="button" role="menuitem" class=${danger ? "danger" : ""} onClick=${run}><${Icon} name=${icon} />${label}</button>`;
  return html`<div class="menu" role="menu" ref=${ref} style=${`right: ${right}px; ${up ? `bottom: ${above}px` : `top: ${top}px`}`} onKeyDown=${(event) => {
    if (event.key === "Escape" || event.key === "Tab") { event.preventDefault(); return update({ menu: undefined }); }
    const by = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!by) return;
    event.preventDefault();
    const items = [...ref.current.querySelectorAll("button")];
    items[(items.indexOf(document.activeElement) + by + items.length) % items.length].focus();
  }}>
    ${item("pencil", "Edit", () => openEntry(kind, index))}
    ${kind === "inbound" && item("link", "Client link", () => update({ menu: undefined, dialog: { kind: "client", index } }))}
    ${item("files", "Duplicate", () => duplicate(list, index))}
    <hr />${item("trash-2", "Delete", () => removeEntries(list, [index]), true)}
  </div>`;
}

/** Settings outside the lists, straight on the page. */
function Settings({ section, title, about }) {
  const form = formOf("settings", {}, [section]);
  return html`<div class="card-box"><h3>${title}</h3>${about && html`<p class="hint">${about}</p>`}<div class="body"><${Fields} fields=${form.groups[0].fields} value=${state.config[section] ?? {}} path=${[section]} entry=${state.config[section] ?? {}} /></div></div>`;
}
const keptSections = {};
/** A whole section on or off. Turning it on again brings back what was there. */
function Switch({ section, title, about, children, start }) {
  const on = state.config[section] !== undefined;
  const turn = () => { if (on) keptSections[section] = state.config[section]; commit(setIn(state.config, [section], on ? undefined : keptSections[section] ?? start)); };
  return html`<div class="card-box"><div class="turn-on"><div><label for=${`use-${section}`}><b>${title}</b></label><p class="hint">${about}</p></div><input id=${`use-${section}`} type="checkbox" role="switch" checked=${on} onChange=${turn} /></div>${on && children}</div>`;
}

function Section({ tab }) {
  if (tab.id === "advanced") return html`<${Advanced} />`;
  if (tab.id === "log") {
    return html`<${Switch} section="log" title="Configure logging" about="Without this the node writes warnings and errors." start=${{ level: "warn", timestamp: true }}><div class="body"><${Fields} fields=${formOf("settings", {}, ["log"]).groups[0].fields} value=${state.config.log} path=${["log"]} entry=${state.config.log ?? {}} /></div></${Switch}>`;
  }
  if (tab.id === "dns") {
    const on = state.config.dns !== undefined;
    return html`<${Switch} section="dns" title="Enable DNS" about="Enable the built-in DNS." start=${{ servers: [{ type: "local", tag: "dns-local" }], final: "dns-local" }} />
      ${on && html`<${Settings} section="dns" title="Global settings" />
        ${[["dnsserver", "Servers", "globe"], ["dnsrule", "Rules", "waypoints"]].map(([kind, title, icon]) => html`<div class="card-box" key=${kind}><div class="card-head"><h3><${Icon} name=${icon} />${title}</h3><button type="button" class="quiet" onClick=${() => openNew(kind)}><${Icon} name="plus" />${LISTS[kind].add}</button></div><${Table} kind=${kind} title=${`DNS ${title}`} /></div>`)}`}`;
  }
  return html`<${Table} key=${tab.list} kind=${tab.list} />${tab.id === "routing" && html`<${Settings} section="route" title="Global settings" about="For traffic that no rule sends anywhere." />`}`;
}

/** JSON in colours, as text nodes. */
function paint(text) {
  const parts = [];
  let last = 0;
  for (const found of text.matchAll(/("(?:[^"\\\n]|\\.)*")(\s*:)?|\b(true|false|null)\b|-?\b\d+(?:\.\d+)?\b/g)) {
    if (found.index > last) parts.push(text.slice(last, found.index));
    const [all, string, colon] = found;
    if (string && colon) parts.push(html`<i class="k">${string}</i>`, colon);
    else parts.push(html`<i class=${string ? "s" : "n"}>${all}</i>`);
    last = found.index + all.length;
  }
  parts.push(text.slice(last));
  return parts;
}


const PARTS = { all: ["All"], inbounds: ["Inbounds", ["inbounds"]], outbounds: ["Outbounds", ["outbounds"]], routing: ["Routing Rules", ["route", "rules"]] };
const textOf = (config, part) => JSON.stringify(PARTS[part][1] ? getIn(config, PARTS[part][1]) ?? [] : config, null, 2);
function readPart(text, part) {
  const path = PARTS[part][1];
  if (!path) return kit.importSingboxConfig(text, TARGET);
  // The kit reads whole configs. The extra text stays on the last line before the part, so that lines still count from 1.
  const read = kit.importSingboxConfig(`{"${path.at(-1)}":${text}\n}`, TARGET);
  if (!read.config && path.length === 1) return read;
  try { return { config: setIn(state.config, path, path.length === 1 ? read.config[path[0]] : JSON.parse(text)), issues: read.issues }; } catch (error) { return { issues: [{ message: `This is not valid JSON yet. ${error.message}` }] }; }
}

function JsonEditor({ part }) {
  const [draft, setDraft] = useState();
  const text = draft ?? textOf(state.config, part);
  // A change from elsewhere, such as undo, replaces the text.
  const known = useRef(state.config);
  useEffect(() => { if (known.current !== state.config) { known.current = state.config; setDraft(undefined); } });
  const read = draft === undefined ? undefined : readPart(draft, part);
  const edit = (value) => {
    setDraft(value);
    const next = readPart(value, part);
    if (next.config) { known.current = next.config; commit(next.config, "json"); }
  };
  return html`<div class="paper"><div class="numbers" aria-hidden="true">${text.split("\n").map((_, index) => index + 1).join("\n")}</div>
      <div class="layers"><pre aria-hidden="true">${paint(`${text}\n`)}</pre>
      <textarea id="json" aria-label="The config as JSON" spellcheck=${false} autocapitalize="off" value=${text} onInput=${(event) => edit(event.target.value)}
        onKeyDown=${(event) => { if (event.key === "Tab" && !event.shiftKey) { event.preventDefault(); event.target.setRangeText("  ", event.target.selectionStart, event.target.selectionEnd, "end"); edit(event.target.value); } }} /></div></div>
    ${read && !read.config && html`<p class="note error" role="alert"><${Icon} name="circle-alert" size=${14} /><span>${read.issues[0].message} The forms keep the last valid version.</span></p>`}`;
}

/** Lines that went and came, with three lines around them. */
function linesOf(before, after) {
  const [a, b] = [before.split("\n"), after.split("\n")];
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start += 1;
  let end = 0;
  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end += 1;
  const [x, y] = [a.slice(start, a.length - end), b.slice(start, b.length - end)];
  const lines = a.slice(0, start).map((text) => ["", text]);
  if (x.length * y.length > 4e6) lines.push(...x.map((text) => ["-", text]), ...y.map((text) => ["+", text]));
  else {
    const best = Array.from({ length: x.length + 1 }, () => new Uint32Array(y.length + 1));
    for (let i = x.length - 1; i >= 0; i -= 1) for (let j = y.length - 1; j >= 0; j -= 1) best[i][j] = x[i] === y[j] ? best[i + 1][j + 1] + 1 : Math.max(best[i + 1][j], best[i][j + 1]);
    let [i, j] = [0, 0];
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && x[i] === y[j]) { lines.push(["", x[i]]); i += 1; j += 1; }
      else if (j >= y.length || (i < x.length && best[i + 1][j] >= best[i][j + 1])) { lines.push(["-", x[i]]); i += 1; }
      else { lines.push(["+", y[j]]); j += 1; }
    }
  }
  lines.push(...a.slice(a.length - end).map((text) => ["", text]));
  const near = lines.map((_, index) => lines.slice(Math.max(0, index - 3), index + 4).some(([sign]) => sign !== ""));
  return lines.flatMap((line, index) => (near[index] ? [line] : index === 0 || near[index - 1] ? [["…", ""]] : []));
}
function Diff({ part }) {
  const [before, after] = [textOf(state.saved, part), textOf(state.config, part)];
  if (before === after) return html`<p class="blank">No changes.</p>`;
  return html`<div class="diff">${linesOf(before, after).map(([sign, text], index) => html`<div key=${index} class=${{ "+": "added", "-": "removed", "…": "gap" }[sign] ?? ""}><span>${sign}</span><code>${text}</code></div>`)}</div>`;
}
function Advanced() {
  return html`<div class="card-box diff-card"><input id="show-diff" type="checkbox" role="switch" checked=${state.diff} onChange=${() => update({ diff: !state.diff })} /><div><label for="show-diff"><b>Show diff vs last saved</b></label><p class="hint">${state.diff ? "Green and red lines show additions and removals compared to the last saved version." : "Valid JSON is merged into the draft automatically while you type."}</p></div>
      <button type="button" class="quiet" onClick=${() => update({ dialog: { kind: "import" } })}><${Icon} name="import" />Import</button></div>
    <div class="segments" role="radiogroup" aria-label="Part of the config">${Object.entries(PARTS).map(([id, [label]]) => html`<button type="button" role="radio" key=${id} aria-checked=${state.part === id} onClick=${() => update({ part: id })}>${label}</button>`)}</div>
    ${state.diff ? html`<${Diff} part=${state.part} />` : html`<div class="json"><${JsonEditor} key=${state.part} part=${state.part} /></div>`}`;
}

// Dialogs

function Dialog({ title, icon, docs, children, footer, wide, onAsk }) {
  const ref = useRef();
  useLayoutEffect(() => { const opener = document.activeElement; ref.current.showModal(); return () => opener?.isConnected && opener.focus(); }, []);
  return html`<dialog ref=${ref} class=${wide ? "wide" : ""} aria-label=${title} onCancel=${(event) => { event.preventDefault(); onAsk(); }} onKeyDown=${(event) => { if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); onAsk(); } }} onPointerDown=${(event) => event.target === ref.current && onAsk()}>
    <header><h2>${icon && html`<${Icon} name=${icon} size=${18} />`}${title}${docs && html`<${Help} href=${docs} />`}</h2><${IconButton} icon="x" label="Close" onClick=${onAsk} /></header><div class="content">${children}</div>${footer && html`<footer>${footer}</footer>`}</dialog>`;
}
const Help = ({ href }) => html`<a class="help" href=${href} target="_blank" rel="noreferrer" aria-label="sing-box docs" title="sing-box docs"><${Icon} name="circle-question-mark" /></a>`;

function Confirm() {
  const { title, text, action, danger, run } = state.confirm;
  const close = () => update({ confirm: undefined });
  return html`<${Dialog} title=${title} onAsk=${close} footer=${html`<button type="button" class="quiet" onClick=${close}>Cancel</button><button type="button" class=${`main${danger ? " danger" : ""}`} onClick=${() => { state.confirm = undefined; run(); }}>${action}</button>`}><p>${text}</p></${Dialog}>`;
}

function ClientDialog({ index }) {
  const entry = state.config.inbounds[index];
  const close = () => update({ dialog: undefined });
  const own = kit.listInboundUsers(entry)[0]?.login;
  const login = kit.isManagedInboundType(entry.type) ? kit.getUserLogin(entry, sampleUser) : own;
  const result = login ? kit.inboundToOutbound(entry, login, { address: state.address, tag: entry.tag ?? entry.type }) : undefined;
  const link = result?.ok ? kit.outboundToUri(result.value) : undefined;
  const problems = [...(result ? (result.ok ? result.warnings : result.errors) : []), ...(link ? (link.ok ? link.warnings : link.errors) : [])];
  const json = result?.ok ? JSON.stringify(result.value, null, 2) : "";
  return html`<${Dialog} title=${`Client link for ${entry.tag ?? entry.type}`} icon="link" wide onAsk=${close} footer=${html`<button type="button" class="quiet" onClick=${close}>Close</button>`}><div class="client">
    <p class="hint">This is what a user's app gets for this inbound. It uses a sample user.</p>
    <div class="field"><div class="label"><label for="address">Address of the server</label></div><div class="input"><input id="address" value=${state.address} spellcheck=${false} autocapitalize="off" onInput=${(event) => update({ address: event.target.value })} /></div></div>
    ${!login && html`<p class="note info"><${Icon} name="info" size=${14} /><span>This inbound has no login to show. Add a user first.</span></p>`}
    ${problems.map((issue) => html`<p class=${`note ${issue.severity}`}><${Icon} name="triangle-alert" size=${14} /><span>${issue.message} ${adviceOf(issue)}</span></p>`)}
    ${link?.ok && html`<section><header><h3>Share link</h3><${CopyButton} text=${link.value} /></header><pre class="link">${link.value}</pre></section>`}
    ${json && html`<section><header><h3>sing-box client</h3><${CopyButton} text=${json} /></header><pre>${paint(json)}</pre></section>`}
  </div></${Dialog}>`;
}

function ImportDialog() {
  const [text, setText] = useState("");
  const close = () => update({ dialog: undefined });
  const read = text.trim() === "" ? undefined : kit.importSingboxConfig(text, { ...TARGET, migrate: true });
  const errors = read?.issues.filter((issue) => issue.severity === "error") ?? [];
  const load = async (event) => { const file = event.target.files[0]; if (file) setText(await file.text()); };
  const run = () => { state.dialog = undefined; commit(read.config); toast("Imported.", true); };
  return html`<${Dialog} title="Import a config" icon="import" wide onAsk=${close} footer=${html`<button type="button" class="quiet" onClick=${close}>Cancel</button><button type="button" class="main" disabled=${!read?.config} onClick=${run}>Import</button>`}>
    <p class="hint">Paste a sing-box config or choose a file. It stays in this browser. Settings from older versions are brought up to date.</p>
    <textarea id="import" class="code" rows="10" aria-label="sing-box config" spellcheck=${false} value=${text} onInput=${(event) => setText(event.target.value)} placeholder='{ "inbounds": [ … ] }' />
    <input id="import-file" type="file" accept=".json,.jsonc,.txt,application/json" aria-label="Choose a file" onChange=${load} />
    ${read && !read.config && html`<p class="note error"><${Icon} name="circle-alert" size=${14} /><span>${read.issues[0].message}</span></p>`}
    ${read?.config && html`<p class="note info"><${Icon} name="info" size=${14} /><span>${toList(read.config.inbounds).length} inbounds, ${toList(read.config.outbounds).length} outbounds. ${read.changes.length > 0 ? `${read.changes.length} older ${read.changes.length === 1 ? "setting is" : "settings are"} updated. ` : ""}${errors.length > 0 ? `${errors.length} ${errors.length === 1 ? "error" : "errors"} to fix after the import.` : "No errors."}</span></p>`}
  </${Dialog}>`;
}

// The page

function placeOf(path, config) {
  const keys = path.split("/").slice(1);
  const at = ["route", "dns"].includes(keys[0]) ? 2 : 1;
  const entry = /^\d+$/.test(keys[at] ?? "") ? getIn(config, keys.slice(0, at + 1)) : undefined;
  const name = entry?.tag ?? (entry ? `${keys[at - 1] === "rules" ? "rule" : keys[at - 1]} ${Number(keys[at]) + 1}` : undefined);
  return name ? [name, ...keys.slice(at + 1)].join(" / ") : keys.join(" / ");
}
function Validation() {
  const errors = state.issues.filter((issue) => issue.severity === "error");
  const rows = errors.length > 0 ? errors : state.issues.filter((issue) => issue.severity === "warning");
  if (rows.length === 0) return null;
  return html`<div class=${`alert ${errors.length > 0 ? "error" : "warning"}`} role=${errors.length > 0 ? "alert" : "status"}><h3>${errors.length > 0 ? "Validation errors" : "Warnings"}</h3><ul>${rows.slice(0, 12).map((issue) => html`<li key=${issue.code + issue.path}><button type="button" onClick=${() => openIssue(issue)}><b>${placeOf(issue.path, state.config) || "Config"}</b>: ${issue.message}</button></li>`)}</ul>${rows.length > 12 && html`<p>…and ${rows.length - 12} more</p>`}</div>`;
}

function impactText(changed) {
  if (!changed) return ["", "All changes saved"];
  if (!state.sync) return ["", "Nodes keep the old config until you sync them."];
  const impact = kit.getLiveApplyImpact(state.saved, state.config);
  if (impact.mode === "restart") return ["stop", "Saving restarts sing-box. Everyone is disconnected for a moment.", impact.reasons.join(" ")];
  if (impact.mode === "none" || impact.disconnects.length === 0) return ["go", "Saving disconnects nobody."];
  return ["part", `Saving disconnects users of ${impact.disconnects.join(", ")}. Everyone else stays connected.`];
}
function SaveBar() {
  const errors = state.issues.some((issue) => issue.severity === "error");
  const changed = kit.diffConfigs(state.saved, state.config).length > 0;
  const [tone, text, why] = impactText(changed);
  return html`<footer class="save">
    <p class=${`impact ${tone}`} title=${why}>${text}${changed && html` <button type="button" class="text" onClick=${() => { state.diff = true; state.part = "all"; openTab("advanced"); }}>Show changes</button>`}</p>
    <div class="buttons"><label class="sync"><input type="checkbox" class="box" checked=${state.sync} onChange=${() => update({ sync: !state.sync })} />Sync Nodes</label>
    ${changed ? html`<button type="button" class="quiet unsaved" title="Unsaved changes" onClick=${() => { commit(state.saved); toast("Discarded your changes.", true); }}>Discard</button>` : html`<button type="button" class="quiet" onClick=${back}>Cancel</button>`}
    <button type="button" class="main" disabled=${!changed || errors} title=${errors ? "Fix the errors first" : undefined} onClick=${() => { state.saved = state.config; toast("Saved in this preview. No node was changed."); }}>Save</button></div>
  </footer>`;
}
const back = () => toast("In the panel this goes back to the list of cores.");

function Toast() {
  const ref = useRef();
  // Shown again each time, so that it lies above an open dialog.
  useEffect(() => { ref.current?.hidePopover?.(); if (state.toast) ref.current?.showPopover?.(); }, [state.toast]);
  return html`<div class="toast" role="status" popover="manual" ref=${ref}>${state.toast && html`<p>${state.toast.text}${state.toast.canUndo && html`<button type="button" onClick=${undo}>Undo</button>`}</p>`}</div>`;
}

function App() {
  const tab = TABS.find((item) => item.id === state.tab) ?? TABS[0];
  const list = LISTS[tab.list];
  const strip = useRef();
  useEffect(() => { strip.current?.querySelector("[aria-current]")?.scrollIntoView({ block: "nearest", inline: "nearest" }); }, [state.tab]);
  const levelOfTab = (item) => {
    const base = kindsOf(item).flatMap((kind) => entriesOf(LISTS[kind]).map(({ path }) => worst(path)));
    return base.includes("error") ? "error" : undefined;
  };
  return html`
    <header class="top"><${IconButton} icon="arrow-left" label="Back to cores" onClick=${back} />
      <div class="input"><input id="core-name" aria-label="Core name" value=${state.name} spellcheck=${false} autocomplete="off" onInput=${(event) => update({ name: event.target.value })} /></div>
      <span class="select"><select id="core-type" aria-label="Core type"><option>sing-box</option><option disabled>Xray</option><option disabled>WireGuard</option></select><${Icon} name="chevron-down" /></span>
      <p class="sample">Preview with sample data</p></header>
    <div class="heading"><div><h1>${tab.label}<${Help} href=${DOCS + tab.docs} /></h1><p>${tab.about}</p></div>${list && html`<button type="button" class="main" onClick=${() => openNew(tab.list)}><${Icon} name="plus" />${list.add}</button>`}</div>
    <nav aria-label="Sections" ref=${strip}>${TABS.map((item) => html`<a key=${item.id} href=${`#${item.id}`} aria-current=${item.id === tab.id ? "page" : undefined} onClick=${(event) => { event.preventDefault(); openTab(item.id); }}><${Icon} name=${item.icon} />${item.label}${levelOfTab(item) && html`<i class="dot" role="img" aria-label="Has problems"></i>`}</a>`)}</nav>
    <main key=${tab.id}><${Validation} /><${Section} tab=${tab} /></main>
    <${SaveBar} />
    ${state.menu && html`<${Menu} key=${state.menu.kind + state.menu.index} />`}
    ${state.edit && html`<${EntryDialog} key=${pointer(state.edit.path)} />`}
    ${state.dialog?.kind === "client" && html`<${ClientDialog} index=${state.dialog.index} />`}
    ${state.dialog?.kind === "import" && html`<${ImportDialog} />`}
    ${state.confirm && html`<${Confirm} />`}
    <${Toast} />`;
}

SMALL.addEventListener("change", draw);
addEventListener("keydown", (event) => {
  if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== "z" || state.dialog || state.edit || state.confirm) return;
  event.preventDefault();
  if (event.shiftKey) redo(); else undo();
});
addEventListener("hashchange", () => { const id = location.hash.slice(1); if (TABS.some((item) => item.id === id) && id !== state.tab) openTab(id); });

// A new version of the page keeps the edits, but never carries keys or passwords: those come back from the sample or are asked for again.
const SECRETS = new Set(["password", "private_key", "pre_shared_key", "psk", "uuid", "userkey", "token", "secret", "key", "auth", "auth_str", "username", "auth_key", "private_key_passphrase"]);
const HIDDEN = "\u0000";
const hideSecrets = (config) => JSON.parse(JSON.stringify(config, (key, value) => (SECRETS.has(key) && value ? HIDDEN : value)));
const fillSecrets = (value, sample) => (value === HIDDEN ? sample ?? "" : Array.isArray(value) ? value.map((item, index) => fillSecrets(item, item?.tag ? sample?.find?.((other) => other.tag === item.tag) : sample?.[index])) : isObject(value) ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, fillSecrets(item, sample?.[key])])) : value);

function start(kept) {
  if (kept?.config) Object.assign(state, { config: fillSecrets(kept.config, openConfig), saved: fillSecrets(kept.saved, savedConfig), tab: kept.tab, address: kept.address, name: kept.name ?? state.name });
  const id = location.hash.slice(1);
  if (TABS.some((item) => item.id === id)) state.tab = id;
  draw();
}
const hot = window.claude?.hot;
hot?.snapshot?.(() => ({ config: hideSecrets(state.config), saved: hideSecrets(state.saved), tab: state.tab, address: state.address, name: state.name }));
if (hot?.ready) hot.ready(start); else start(hot?.data ?? {});
