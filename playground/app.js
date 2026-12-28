import * as kit from "./kit.js";
import { html, render, useEffect, useRef, useState } from "./preact.js";
import { adviceOf, CopyButton, Form, getIn, Icon, IconButton, isObject, Issues, JsonInput, pointer, setIn, store, TARGET, toList } from "./fields.js";
import { openConfig, presetNotes, sampleUser, savedConfig } from "./sample.js";

const VERSION = kit.getSingboxReleases()[0].version.replace(/^v/, "");

const DEFINITIONS = { log: "LogOptions", route: "RouteOptions", dns: "DNS" };
const TABS = [
  { id: "inbounds", label: "Inbounds", lists: [{ base: ["inbounds"], kind: "inbound", add: "Add inbound" }] },
  { id: "routing", label: "Routing", lists: [{ base: ["route", "rules"], kind: "rule", add: "Add rule" }, { base: ["route", "rule_set"], kind: "ruleset", title: "Rule sets", add: "Add rule set" }] },
  { id: "outbounds", label: "Outbounds", lists: [{ base: ["outbounds"], kind: "outbound", add: "Add outbound" }] },
  { id: "endpoints", label: "Endpoints", lists: [{ base: ["endpoints"], kind: "endpoint", add: "Add endpoint" }] },
  { id: "dns", label: "DNS", lists: [{ base: ["dns", "servers"], kind: "dnsserver", title: "Servers", add: "Add DNS server" }, { base: ["dns", "rules"], kind: "dnsrule", title: "Rules", add: "Add DNS rule" }] },
  { id: "general", label: "General", lists: [{ kind: "settings" }] }
];
const SETTINGS = [
  { path: ["log"], title: "Log", detail: "How much sing-box writes down" },
  { path: ["route"], title: "Routing defaults", detail: "Where unmatched traffic goes" },
  { path: ["dns"], title: "DNS defaults", detail: "Default server and address family" }
];

// State. One object, changed by the functions below, drawn from the top each time.
const state = { config: openConfig, saved: savedConfig, past: [], future: [], tab: "inbounds", selected: { inbounds: ["inbounds", 0] }, pane: "settings", view: "form", dialog: undefined, issuesOpen: false, toast: "", address: "vpn.example.com", search: "", detail: false };
const CONTROL = "input, select, textarea, button:not([aria-label^='Remove'])";
let lastEdit = { key: "", at: 0 };
let toastTimer;

function draw() {
  store.config = state.config;
  store.issues = kit.analyzeConfig(state.config, TARGET);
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
  update({ config, [from]: state[from].slice(0, -1), [to]: [...state[to], state.config] });
};
const undo = () => step("past", "future");
const redo = () => step("future", "past");

function toast(text) {
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => update({ toast: "" }), 5000);
  update({ toast: text });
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

store.change = (path, value) => {
  let config = setIn(state.config, path, value);
  if (path.at(-1) === "tag" && typeof path.at(-2) === "number") {
    const list = path.at(-3);
    const before = getIn(state.config, path);
    if (path.length <= 4 && getIn(state.config, path.slice(0, -2)).filter((item) => item.tag === before).length === 1) config = renameTag(config, list, before, value);
  }
  commit(config, pointer(path));
};
store.replace = (path, value) => commit(setIn(state.config, path, value));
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
    return { label: "", groups: [{ id: "settings", label: SETTINGS.find((item) => item.path[0] === path[0]).title, fields: kit.getDefinitionFields(DEFINITIONS[path[0]]).filter((field) => !lists.has(field.name)) }] };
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
const actionOf = (rule) => ((rule.action ?? "route") === "route" ? rule.outbound ?? rule.server ?? "not set" : ACTIONS[rule.action] ?? rule.action);
const capital = (text) => (text.charAt(0).toUpperCase() + text.slice(1)).replace(/\b(ip|dns|tls|quic|http)\b/gi, (word) => word.toUpperCase());

function conditionsOf(rule) {
  const text = kit.describeConditions(rule);
  return text === "" || /^everything$/i.test(text) ? "All traffic" : text.charAt(0).toUpperCase() + text.slice(1).replace(/^p is private/, "P is private").replace(/^(rotocol is )(dns|quic|http|tls)\b/, (_, start, name) => start + name.toUpperCase());
}

function describe(kind, entry, path) {
  if (kind === "rule" || kind === "dnsrule") return { title: conditionsOf(entry), result: actionOf(entry), tone: entry.action === "reject" ? "stop" : (entry.action ?? "route") === "route" ? "go" : "" };
  if (kind === "ruleset") return { title: toList(entry.tag)[0] ?? "Without a tag", detail: `${capital(entry.type ?? "inline")}${entry.url ? ` from ${entry.url}` : ""}` };
  if (kind === "dnsserver") return { title: entry.tag ?? "Without a tag", detail: `${{ local: "The system's own DNS", https: "HTTPS", tls: "TLS", udp: "UDP", tcp: "TCP", quic: "QUIC", h3: "HTTP/3" }[typeOf(kind, entry)] ?? capital(typeOf(kind, entry))}${entry.server ? `, ${entry.server}` : ""}` };
  const explained = kit.explainConfig(state.config).find((item) => item.path === pointer(path))?.detail ?? "";
  if (kind !== "inbound" && kind !== "endpoint") return { title: entry.tag ?? "Without a tag", detail: `${kit.getTypeName(entry.type)}. ${capital(explained)}`, short: `${kit.getTypeName(entry.type)}${entry.server ? `, ${entry.server}` : entry.outbounds ? ` of ${entry.outbounds.join(", ")}` : ""}` };
  const networks = /\(((?:TCP|UDP)(?: and (?:TCP|UDP))?)\)/.exec(explained)?.[1]?.replace(" and ", " + ");
  const security = entry.tls?.enabled ? (entry.tls.reality?.enabled ? "REALITY" : "TLS") : "";
  const wrap = { ws: "WebSocket", grpc: "gRPC", httpupgrade: "HTTPUpgrade", http: "HTTP", quic: "QUIC" }[entry.transport?.type];
  return { title: entry.tag ?? "Without a tag", detail: `${kit.getTypeName(entry.type)}. ${capital(explained)}`, short: [kit.getTypeName(entry.type), wrap, security].filter(Boolean).join(", "), port: entry.listen_port, networks };
}

const entriesOf = (list) => (list.kind === "settings" ? SETTINGS.map((item) => ({ path: item.path, entry: state.config[item.path[0]] ?? {}, info: item })) : toList(getIn(state.config, list.base)).map((entry, index) => ({ path: [...list.base, index], entry, info: describe(list.kind, entry, [...list.base, index]) })));

const worst = (path) => {
  const at = pointer(path);
  const lists = path.length === 1 && path[0] !== "log" ? /^\/(route\/(rules|rule_set)|dns\/(rules|servers))(\/|$)/ : undefined;
  const found = store.issues.filter((issue) => (issue.path === at || issue.path.startsWith(`${at}/`)) && !lists?.test(issue.path));
  return found.some((issue) => issue.severity === "error") ? "error" : found.some((issue) => issue.severity === "warning") ? "warning" : undefined;
};
const Mark = ({ level }) => level && html`<span class=${`mark ${level}`} role="img" aria-label=${level === "error" ? "Has an error" : "Has a warning"}><${Icon} name=${level === "error" ? "circle-alert" : "triangle-alert"} size=${15} /></span>`;

const select = (path, more = {}) => update({ selected: { ...state.selected, [state.tab]: path }, detail: true, ...more });
function openTab(id) {
  if (location.hash.slice(1) !== id) history.replaceState(null, "", `#${id}`);
  update({ tab: id, view: "form", detail: false, search: "" });
}

function addEntry(base, entry) {
  const list = toList(getIn(state.config, base));
  // A new rule after a catch-all would never be used, but where it belongs only the person knows. The end is what the list shows.
  commit(setIn(state.config, base, [...list, entry]));
  select([...base, list.length], { dialog: undefined, pane: "settings" });
}
const freshTag = (tag, base) => kit.freeTag(tag, [...toList(getIn(state.config, base)), ...(base[0] === "outbounds" || base[0] === "inbounds" ? toList(state.config.endpoints) : [])].map((item) => item.tag ?? ""));

function removeEntry(path) {
  const base = path.slice(0, -1);
  const index = path.at(-1);
  const gone = getIn(state.config, path);
  commit(setIn(state.config, base, getIn(state.config, base).filter((_, other) => other !== index)));
  update({ detail: false, selected: { ...state.selected, [state.tab]: [...base, Math.max(0, index - 1)] } });
  toast(`${gone.tag ? `Removed ${gone.tag}` : "Removed the rule"}. Undo brings it back.`);
}
function moveEntry(base, from, to) {
  const list = [...getIn(state.config, base)];
  if (to < 0 || to >= list.length || from === to) return;
  list.splice(to, 0, ...list.splice(from, 1));
  commit(setIn(state.config, base, list));
  select([...base, to], { detail: state.detail });
}
function duplicate(path) {
  const base = path.slice(0, -1);
  const entry = structuredClone(getIn(state.config, path));
  if (entry.tag) entry.tag = freshTag(entry.tag, base);
  if (base[0] === "inbounds" && entry.listen_port) entry.listen_port = kit.freePort(state.config, entry.listen_port + 1, ["tcp", "udp"]);
  addEntry(base, entry);
}

/** Opens the place an issue is about. */
function openIssue(issue) {
  const keys = issue.path.split("/").slice(1).map((key) => key.replace(/~1/g, "/").replace(/~0/g, "~")).map((key) => (/^\d+$/.test(key) ? Number(key) : key));
  const tab = TABS.find(({ lists }) => lists.some(({ base }) => base && typeof keys[base.length] === "number" && base.every((key, index) => key === keys[index])));
  if (!tab) {
    if (!DEFINITIONS[keys[0]]) return update({ view: "json" });
    // Without entries the list itself is meant, such as the rules.
    const list = TABS.find(({ lists }) => lists.some(({ base }) => base?.join() === keys.join()));
    if (list) return openTab(list.id);
    openTab("general");
    return select([keys[0]], { pane: "settings" });
  }
  const length = tab.lists.find(({ base }) => base.every((key, index) => key === keys[index])).base.length;
  openTab(tab.id);
  select(keys.slice(0, length + 1), { pane: "settings" });
  requestAnimationFrame(() => {
    for (let size = keys.length; size > length + 1; size -= 1) {
      const target = document.querySelector(`[data-path="${CSS.escape(pointer(keys.slice(0, size)))}"]`);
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

// Parts of the page

function List({ tab }) {
  const dragged = useRef();
  const total = tab.lists.reduce((sum, list) => sum + (list.base ? toList(getIn(state.config, list.base)).length : 0), 0);
  const matches = ({ entry, info }) => state.search === "" || JSON.stringify([entry, info.title]).toLowerCase().includes(state.search.toLowerCase());
  const chosen = pointer(state.selected[tab.id] ?? firstOf(tab) ?? []);
  return html`<div class="list">
    ${total > 7 && html`<label class="search"><${Icon} name="search" /><input id="search" type="search" placeholder="Search" aria-label="Search" value=${state.search} onInput=${(event) => update({ search: event.target.value })} /></label>`}
    ${tab.lists.map((list) => {
      const entries = entriesOf(list);
      const isRules = list.kind === "rule" || list.kind === "dnsrule";
      return html`<section key=${list.kind}>
        ${list.title && html`<h2>${list.title}</h2>`}
        ${entries.length === 0 && html`<p class="empty">${EMPTY[list.kind]}</p>`}
        <ol class=${isRules ? "rules" : ""}>${entries.filter(matches).map(({ path, entry, info }) => html`<li key=${pointer(path)} draggable=${list.base ? "true" : undefined}
          onDragStart=${(event) => { dragged.current = path; event.dataTransfer.effectAllowed = "move"; }}
          onDragOver=${(event) => { if (dragged.current && pointer(dragged.current.slice(0, -1)) === pointer(path.slice(0, -1))) { event.preventDefault(); event.currentTarget.classList.add("over"); } }}
          onDragLeave=${(event) => event.currentTarget.classList.remove("over")}
          onDrop=${(event) => { event.preventDefault(); event.currentTarget.classList.remove("over"); moveEntry(path.slice(0, -1), dragged.current.at(-1), path.at(-1)); dragged.current = undefined; }}>
          <button type="button" aria-current=${chosen === pointer(path) ? "true" : undefined} onClick=${() => select(path)}>
            ${isRules && html`<span class="order">${path.at(-1) + 1}</span>`}
            ${(list.kind === "inbound" || list.kind === "endpoint") && html`<span class="port"><b>${info.port ?? "None"}</b>${info.networks && html`<small>${info.networks}</small>`}</span>`}
            <span class="what"><b>${info.title}</b>${isRules ? html`<span class=${`result ${info.tone}`}>${info.result}</span>` : html`<small>${info.short ?? info.detail}</small>`}</span>
            <${Mark} level=${worst(path)} />
          </button></li>`)}
          ${list.kind === "rule" && entries.length > 0 && html`<li class="rest"><button type="button" onClick=${() => { openTab("general"); select(["route"]); }}><span class="order"></span><span class="what"><b>Everything else</b><span class="result go">${state.config.route?.final ?? toList(state.config.outbounds)[0]?.tag ?? "direct"}</span></span></button></li>`}
        </ol>
        ${list.add && html`<button type="button" class="add" onClick=${() => update({ dialog: { kind: "add", list } })}><${Icon} name="plus" />${list.add}</button>`}
      </section>`;
    })}
  </div>`;
}
const EMPTY = {
  inbound: "No inbounds yet. Add one so that users can connect.",
  rule: "No rules. All traffic takes the default outbound.",
  ruleset: "Lists of domains or addresses that rules can use.",
  outbound: "No outbounds. sing-box then connects directly.",
  endpoint: "WireGuard, OpenVPN and similar tunnels go here.",
  dnsserver: "No DNS servers. sing-box uses the one of the system.",
  dnsrule: "No DNS rules. The default server answers everything."
};
function firstOf(tab) {
  for (const list of tab.lists) {
    const first = entriesOf(list)[0];
    if (first) return first.path;
  }
  return undefined;
}

function Client({ entry }) {
  const own = kit.listInboundUsers(entry)[0]?.login;
  const login = kit.isManagedInboundType(entry.type) ? kit.getUserLogin(entry, sampleUser) : own;
  const result = login ? kit.inboundToOutbound(entry, login, { address: state.address, tag: entry.tag ?? entry.type }) : undefined;
  const link = result?.ok ? kit.outboundToUri(result.value) : undefined;
  const problems = [...(result ? (result.ok ? result.warnings : result.errors) : []), ...(link ? (link.ok ? link.warnings : link.errors) : [])];
  const json = result?.ok ? JSON.stringify(result.value, null, 2) : "";
  return html`<div class="client">
    <p>This is what a user's app gets for this inbound. It uses a sample user.</p>
    <div class="field"><div class="label"><label for="address">Address of the server</label></div><div class="input"><input id="address" value=${state.address} spellcheck=${false} autocapitalize="off" onInput=${(event) => update({ address: event.target.value })} /></div></div>
    ${!login && html`<p class="note info"><${Icon} name="info" size=${14} /><span>This inbound has no login to show. Add a user first.</span></p>`}
    ${problems.map((issue) => html`<p class=${`note ${issue.severity}`}><${Icon} name="triangle-alert" size=${14} /><span>${issue.message} ${adviceOf(issue)}</span></p>`)}
    ${link?.ok && html`<section><header><h3>Share link</h3><${CopyButton} text=${link.value} /></header><pre class="link">${link.value}</pre></section>`}
    ${json && html`<section><header><h3>sing-box client</h3><${CopyButton} text=${json} /></header><pre>${paint(json)}</pre></section>`}
  </div>`;
}

function Detail({ tab }) {
  const path = state.selected[tab.id] ?? firstOf(tab);
  const entry = path && (path.length === 1 ? state.config[path[0]] ?? {} : getIn(state.config, path));
  if (!entry) return html`<div class="detail blank"><p>${tab.id === "endpoints" ? "Add an endpoint to set it up here." : "Choose something from the list."}</p></div>`;
  const list = tab.lists.find((item) => !item.base || item.base.every((key, index) => key === path[index]));
  const kind = list.kind;
  const info = kind === "settings" ? SETTINGS.find((item) => item.path[0] === path[0]) : describe(kind, entry, path);
  const form = formOf(kind, entry, path);
  const isRule = kind === "rule" || kind === "dnsrule";
  const pane = !form && state.pane === "settings" ? "json" : state.pane === "client" && kind !== "inbound" ? "settings" : state.pane;
  const panes = [["settings", "Settings"], ...(kind === "inbound" ? [["client", "Client"]] : []), ["json", "JSON"]];
  const [base, index] = [path.slice(0, -1), path.at(-1)];
  return html`<article class="detail" key=${pointer(path)}>
    <header>
      <${IconButton} icon="arrow-left" label="Back to the list" class="icon back" onClick=${() => update({ detail: false })} />
      <div class="title"><h2>${isRule ? `${kind === "dnsrule" ? "DNS rule" : "Rule"} ${index + 1}` : info.title}</h2><p>${isRule ? html`${info.title}: <b>${info.result}</b>` : info.detail}</p></div>
      ${kind !== "settings" && html`<div class="tools">
        ${isRule && html`<${IconButton} icon="arrow-up" label="Move up" disabled=${index === 0} onClick=${() => moveEntry(base, index, index - 1)} /><${IconButton} icon="arrow-down" label="Move down" disabled=${index === getIn(state.config, base).length - 1} onClick=${() => moveEntry(base, index, index + 1)} />`}
        <${IconButton} icon="files" label="Duplicate" onClick=${() => duplicate(path)} /><${IconButton} icon="trash-2" label="Remove" onClick=${() => removeEntry(path)} />
      </div>`}
    </header>
    <div class="panes" role="tablist">${panes.map(([id, label]) => html`<button type="button" role="tab" key=${id} aria-selected=${pane === id} onClick=${() => update({ pane: id })}>${label}</button>`)}</div>
    ${pane === "settings" && html`<${Issues} path=${path} deep=${false} /><${Form} form=${form} entry=${entry} path=${path} kind=${kind} />`}
    ${pane === "client" && html`<${Client} entry=${entry} />`}
    ${pane === "json" && html`<div class="raw"><${Issues} path=${path} deep=${!form} /><${JsonInput} id="entry-json" rows=${16} value=${entry} onChange=${(value) => isObject(value) && store.change(path, value)} /></div>`}
  </article>`;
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

function Json() {
  const formatted = JSON.stringify(state.config, null, 2);
  const [draft, setDraft] = useState();
  const under = useRef();
  const text = draft ?? formatted;
  // A change from elsewhere, such as undo, replaces the text.
  const known = useRef(state.config);
  useEffect(() => { if (known.current !== state.config) { known.current = state.config; setDraft(undefined); } });
  const read = draft === undefined ? undefined : kit.importSingboxConfig(draft, TARGET);
  const edit = (value) => {
    setDraft(value);
    const next = kit.importSingboxConfig(value, TARGET);
    if (next.config) { known.current = next.config; commit(next.config, "json"); }
  };
  return html`<div class="json">
    <div class="paper"><div class="numbers" aria-hidden="true">${text.split("\n").map((_, index) => index + 1).join("\n")}</div>
      <div class="layers"><pre aria-hidden="true" ref=${under}>${paint(`${text}\n`)}</pre>
      <textarea id="json" aria-label="The whole config as JSON" spellcheck=${false} autocapitalize="off" value=${text} onInput=${(event) => edit(event.target.value)}
        onKeyDown=${(event) => { if (event.key === "Tab" && !event.shiftKey) { event.preventDefault(); event.target.setRangeText("  ", event.target.selectionStart, event.target.selectionEnd, "end"); edit(event.target.value); } }} /></div></div>
    ${read && !read.config && html`<p class="note error bar"><${Icon} name="circle-alert" size=${14} /><span>${read.issues[0].message} The forms keep the last valid version.</span></p>`}
  </div>`;
}

function Dialog({ title, children, wide }) {
  const ref = useRef();
  useEffect(() => { ref.current.showModal(); }, []);
  return html`<dialog ref=${ref} class=${wide ? "wide" : ""} aria-label=${title} onClose=${() => update({ dialog: undefined })} onClick=${(event) => event.target === ref.current && ref.current.close()}>
    <header><h2>${title}</h2><${IconButton} icon="x" label="Close" onClick=${() => ref.current.close()} /></header><div class="content">${children}</div></dialog>`;
}

const TYPES = {
  inbound: ["socks", "http", "mixed", "shadowtls", "hysteria", "snell", "direct", "cloudflared", "tun", "redirect", "tproxy"],
  outbound: ["direct", "urltest", "selector", "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "naive", "hysteria", "shadowtls", "snell", "socks", "http", "ssh", "tor", "block"],
  endpoint: ["wireguard", "tailscale", "openvpn-server", "openvpn-client", "openconnect"],
  dnsserver: ["udp", "https", "tls", "h3", "quic", "tcp", "local", "hosts", "fakeip", "dhcp", "tailscale"]
};
const DNS_NAMES = { udp: "Plain UDP", tcp: "Plain TCP", https: "DNS over HTTPS", tls: "DNS over TLS", h3: "DNS over HTTP/3", quic: "DNS over QUIC", local: "System DNS", hosts: "Hosts file", fakeip: "Fake IP", dhcp: "From DHCP", tailscale: "Tailscale" };

function AddDialog({ list }) {
  const [link, setLink] = useState("");
  const [query, setQuery] = useState("");
  const has = (text) => text.toLowerCase().includes(query.toLowerCase());
  const Card = ({ title, note, onClick }) => html`<button type="button" class="pick" onClick=${onClick}><b>${title}</b>${note && html`<span>${note}</span>`}</button>`;
  const { kind, base } = list;
  if (kind === "inbound") {
    const presets = kit.singboxPresets.filter((preset) => has(preset.label));
    const others = TYPES.inbound.filter((type) => has(kit.getTypeName(type)));
    return html`<${Dialog} title="Add inbound" wide>
      <label class="search"><${Icon} name="search" /><input id="find-type" type="search" placeholder="Search protocols" aria-label="Search protocols" value=${query} onInput=${(event) => setQuery(event.target.value)} autofocus /></label>
      ${presets.length > 0 && html`<h3>Ready to use</h3><p class="hint">With new keys, a free port and users from the panel.</p><div class="picks">${presets.map((preset) => html`<${Card} key=${preset.id} title=${preset.label} note=${presetNotes[preset.id]} onClick=${() => { const next = kit.addInbound(state.config, preset.id, TARGET).inbounds.at(-1); addEntry(base, { ...next, tag: freshTag(preset.id, base) }); }} />`)}</div>`}
      ${others.length > 0 && html`<h3>Other protocols</h3><p class="hint">The panel adds no users to these.</p><div class="picks small">${others.map((type) => html`<${Card} key=${type} title=${kit.getTypeName(type)} onClick=${() => { const next = kit.createDefaultInbound(type, { ...TARGET, tag: freshTag(type, base) }); addEntry(base, next.listen_port ? { ...next, listen_port: kit.freePort(state.config, next.listen_port, ["tcp", "udp"]) } : next); }} />`)}</div>`}
      ${presets.length + others.length === 0 && html`<p class="empty">No protocol has “${query}” in its name.</p>`}
    </${Dialog}>`;
  }
  if (kind === "rule" || kind === "dnsrule") {
    const outbound = state.config.outbounds?.[0]?.tag ?? "direct";
    const server = state.config.dns?.servers?.[0]?.tag ?? "";
    const choices = kind === "rule"
      ? [["Send to an outbound", "Domains, addresses or ports take a certain way out.", { domain_suffix: ["example.com"], action: "route", outbound }], ["Block", "Refuse what matches.", { domain_suffix: ["example.com"], action: "reject" }], ["Block private networks", "Keep users away from the local services of the server.", { ip_is_private: true, action: "reject" }], ["Detect protocol", "Finds the domain, so that rules after it can use it.", { action: "sniff" }], ["Answer DNS", "Lets sing-box answer the DNS requests of users.", { protocol: "dns", action: "hijack-dns" }], ["Look up address", "Turns the domain into an address for the rules after it.", { action: "resolve" }]]
      : [["Ask a certain server", "For the domains you name.", { domain_suffix: ["example.com"], action: "route", server }], ["Refuse", "No answer for the domains you name.", { domain_suffix: ["example.com"], action: "reject" }]];
    return html`<${Dialog} title=${list.add}><div class="picks">${choices.map(([title, note, rule]) => html`<${Card} key=${title} title=${title} note=${note} onClick=${() => addEntry(base, rule)} />`)}</div></${Dialog}>`;
  }
  if (kind === "ruleset") {
    return html`<${Dialog} title="Add rule set"><div class="picks">
      <${Card} title="From a link" note="sing-box downloads the list and keeps it up to date." onClick=${() => addEntry(base, { type: "remote", tag: freshTag("rule-set", base), format: "binary", url: "https://example.com/list.srs" })} />
      <${Card} title="File on the server" note="A .srs or .json file." onClick=${() => addEntry(base, { type: "local", tag: freshTag("rule-set", base), format: "binary", path: "/etc/sing-box/list.srs" })} />
      <${Card} title="Written here" note="Inside this config." onClick=${() => addEntry(base, { type: "inline", tag: freshTag("rule-set", base), rules: [{ domain_suffix: ["example.com"] }] })} /></div></${Dialog}>`;
  }
  const create = { outbound: (type) => kit.createDefaultOutbound(type, { tag: freshTag(type === "direct" || type === "block" ? type : `${type}-out`, base), members: toList(state.config.outbounds).filter((item) => !["urltest", "selector", "block"].includes(item.type)).map((item) => item.tag).slice(0, 2) }), endpoint: (type) => kit.createDefaultEndpoint(type, { tag: freshTag(type, base) }), dnsserver: (type) => kit.createDefaultDnsServer(type, freshTag(`dns-${type}`, base)) }[kind];
  const read = link.trim() === "" ? undefined : kit.uriToOutbound(link.trim());
  return html`<${Dialog} title=${list.add}>
    ${kind === "outbound" && html`<h3><label for="link">From a share link</label></h3>
      <form class="paste" onSubmit=${(event) => { event.preventDefault(); if (read?.ok) addEntry(base, { ...read.value, tag: freshTag(read.value.tag || read.value.type, base) }); }}><div class="input"><input id="link" value=${link} placeholder="vless://, trojan://, ss://, hysteria2://" spellcheck=${false} autocapitalize="off" autocomplete="off" onInput=${(event) => setLink(event.target.value)} /></div><button type="submit" class="main" disabled=${!read?.ok}>Add</button></form>
      ${read && !read.ok && html`<p class="note error"><${Icon} name="circle-alert" size=${14} /><span>${read.errors[0].message}</span></p>`}
      <h3>Or start new</h3>`}
    <div class="picks small">${TYPES[kind].map((type) => html`<${Card} key=${type} title=${kind === "dnsserver" ? DNS_NAMES[type] : kit.getTypeName(type)} onClick=${() => addEntry(base, create(type))} />`)}</div>
  </${Dialog}>`;
}

function ImportDialog() {
  const [text, setText] = useState("");
  const read = text.trim() === "" ? undefined : kit.importSingboxConfig(text, { ...TARGET, migrate: true });
  const errors = read?.issues.filter((issue) => issue.severity === "error") ?? [];
  const load = async (event) => { const file = event.target.files[0]; if (file) setText(await file.text()); };
  return html`<${Dialog} title="Import a config" wide>
    <p>Paste a sing-box config or choose a file. It stays in this browser. Settings from older versions are brought up to date.</p>
    <textarea id="import" class="code" rows="10" aria-label="sing-box config" spellcheck=${false} value=${text} onInput=${(event) => setText(event.target.value)} placeholder='{ "inbounds": [ … ] }' />
    <input id="import-file" type="file" accept=".json,.jsonc,.txt,application/json" aria-label="Choose a file" onChange=${load} />
    ${read && !read.config && html`<p class="note error"><${Icon} name="circle-alert" size=${14} /><span>${read.issues[0].message}</span></p>`}
    ${read?.config && html`<p class="note info"><${Icon} name="info" size=${14} /><span>${toList(read.config.inbounds).length} inbounds, ${toList(read.config.outbounds).length} outbounds. ${read.changes.length > 0 ? `${read.changes.length} older ${read.changes.length === 1 ? "setting is" : "settings are"} updated. ` : ""}${errors.length > 0 ? `${errors.length} ${errors.length === 1 ? "error" : "errors"} to fix after the import.` : "No errors."}</span></p>`}
    <footer><button type="button" class="main" disabled=${!read?.config} onClick=${() => { commit(read.config); store.shown = {}; update({ dialog: undefined, selected: {}, detail: false }); toast("Imported. Undo brings the old config back."); }}>Import</button></footer>
  </${Dialog}>`;
}

const WORD = { added: "Added", removed: "Removed", changed: "Changed", moved: "Moved" };
function placeOf(path, config) {
  const keys = path.split("/").slice(1);
  const at = ["route", "dns"].includes(keys[0]) ? 2 : 1;
  const entry = /^\d+$/.test(keys[at] ?? "") ? getIn(config, keys.slice(0, at + 1)) : undefined;
  const name = entry?.tag ?? (entry ? `${keys[at - 1] === "rules" ? "rule" : keys[at - 1]} ${Number(keys[at]) + 1}` : undefined);
  return name ? [name, ...keys.slice(at + 1)].join(" / ") : keys.join(" / ");
}
function Changes({ diff }) {
  // Someone may look over the shoulder, or the screen may be shared.
  const show = (path, value) => (SECRETS.has(path.split("/").at(-1)) ? "Hidden" : typeof value === "string" ? value : JSON.stringify(value, (key, item) => (SECRETS.has(key) ? "hidden" : item)));
  return html`<${Dialog} title="Changes since the last save" wide>
    <ul class="changes">${diff.map((item) => html`<li key=${item.op + item.path}><span class=${`op ${item.op}`}>${WORD[item.op]}</span><div><b>${placeOf(item.path, item.op === "removed" ? state.saved : state.config)}</b>
      ${item.before !== undefined && html`<code class="old">${show(item.path, item.before)}</code>`}${item.after !== undefined && html`<code class="new">${show(item.path, item.after)}</code>`}</div></li>`)}</ul>
  </${Dialog}>`;
}

const count = (number, word) => `${number} ${word}${number === 1 ? "" : "s"}`;
function impactText(impact) {
  if (impact.mode === "none") return ["", "No changes to save."];
  if (impact.mode === "restart") return ["stop", "Saving restarts sing-box. Everyone is disconnected for a moment.", impact.reasons.join(" ")];
  if (impact.disconnects.length === 0) return ["go", "Saving disconnects nobody."];
  return ["part", `Saving disconnects users of ${impact.disconnects.join(", ")}. Everyone else stays connected.`];
}

function SaveBar() {
  const errors = store.issues.filter((issue) => issue.severity === "error").length;
  const warnings = store.issues.filter((issue) => issue.severity === "warning").length;
  const diff = kit.diffConfigs(state.saved, state.config);
  const impact = kit.getLiveApplyImpact(state.saved, state.config);
  const [tone, text, why] = diff.length === 0 ? impactText({ mode: "none" }) : impactText(impact);
  const save = () => { update({ saved: state.config }); toast("Saved in this preview. No node was changed."); };
  const order = { error: 0, warning: 1, info: 2 };
  return html`<footer class="save">
    ${state.issuesOpen && store.issues.length > 0 && html`<ul class="problems">${[...store.issues].sort((a, b) => order[a.severity] - order[b.severity]).map((issue) => html`<li key=${issue.code + issue.path}><button type="button" onClick=${() => { update({ issuesOpen: false }); openIssue(issue); }}><${Mark} level=${issue.severity === "info" ? undefined : issue.severity} /><span><b>${placeOf(issue.path, state.config) || "Config"}</b>${issue.message}</span></button></li>`)}</ul>`}
    <button type="button" class="status" aria-expanded=${state.issuesOpen} disabled=${store.issues.length === 0} onClick=${() => update({ issuesOpen: !state.issuesOpen })}>
      <span class=${`mark ${errors ? "error" : warnings ? "warning" : "fine"}`}><${Icon} name=${errors ? "circle-alert" : warnings ? "triangle-alert" : "check"} /></span>${errors + warnings === 0 ? "No problems" : [errors && count(errors, "error"), warnings && count(warnings, "warning")].filter(Boolean).join(", ")}</button>
    <p class=${`impact ${tone}`} title=${why}>${text}${diff.length > 0 && html` <button type="button" class="text" onClick=${() => update({ dialog: { kind: "changes", diff } })}>See ${count(diff.length, "change")}</button>`}</p>
    <div class="buttons"><button type="button" class="quiet" disabled=${diff.length === 0} onClick=${() => { commit(state.saved); toast("Discarded. Undo brings your changes back."); }}>Discard</button>
    <button type="button" class="main" disabled=${diff.length === 0 || errors > 0} title=${errors > 0 ? "Fix the errors first" : undefined} onClick=${save}>Save</button></div>
  </footer>`;
}

function App() {
  const tab = TABS.find((item) => item.id === state.tab) ?? TABS[0];
  const badge = (item) => (item.id === "general" ? undefined : toList(getIn(state.config, item.lists[0].base)).length);
  const tabLevel = (item) => { const levels = item.lists.flatMap((list) => entriesOf(list).map(({ path }) => worst(path))); return levels.includes("error") ? "error" : undefined; };
  return html`
    <header class="top"><div class="name"><h1>sing-box core</h1><p>Version ${VERSION}. Preview with sample data, not connected to a node.</p></div>
      <div class="tools"><${IconButton} icon="undo-2" label="Undo" disabled=${state.past.length === 0} onClick=${undo} /><${IconButton} icon="redo-2" label="Redo" disabled=${state.future.length === 0} onClick=${redo} />
        <button type="button" class="quiet" onClick=${() => update({ dialog: { kind: "import" } })}><${Icon} name="import" />Import</button>
        <div class="segments" role="radiogroup" aria-label="View"><button type="button" role="radio" aria-checked=${state.view === "form"} onClick=${() => update({ view: "form" })}><${Icon} name="list-tree" />Form</button><button type="button" role="radio" aria-checked=${state.view === "json"} onClick=${() => update({ view: "json" })}><${Icon} name="braces" />JSON</button></div></div></header>
    ${state.view === "form" ? html`<nav aria-label="Sections">${TABS.map((item) => html`<a key=${item.id} href=${`#${item.id}`} aria-current=${item.id === tab.id ? "page" : undefined} onClick=${(event) => { event.preventDefault(); openTab(item.id); }}>${item.label}${badge(item) !== undefined && html`<span>${badge(item)}</span>`}<${Mark} level=${tabLevel(item)} /></a>`)}</nav>
      <main class=${state.detail ? "open" : ""}><${List} tab=${tab} key=${tab.id} /><${Detail} tab=${tab} /></main>` : html`<main class="full"><${Json} /></main>`}
    <${SaveBar} />
    ${state.dialog?.kind === "add" && html`<${AddDialog} list=${state.dialog.list} />`}
    ${state.dialog?.kind === "import" && html`<${ImportDialog} />`}
    ${state.dialog?.kind === "changes" && html`<${Changes} diff=${state.dialog.diff} />`}
    <div class="toast" role="status">${state.toast && html`<p>${state.toast}</p>`}</div>`;
}

addEventListener("keydown", (event) => {
  if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== "z" || state.dialog) return;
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
  if (kept?.config) Object.assign(state, { config: fillSecrets(kept.config, openConfig), saved: fillSecrets(kept.saved, savedConfig), tab: kept.tab, address: kept.address });
  const id = location.hash.slice(1);
  if (TABS.some((item) => item.id === id)) state.tab = id;
  draw();
}
const hot = window.claude?.hot;
hot?.snapshot?.(() => ({ config: hideSecrets(state.config), saved: hideSecrets(state.saved), tab: state.tab, address: state.address }));
if (hot?.ready) hot.ready(start); else start(hot?.data ?? {});
