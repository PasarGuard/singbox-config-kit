// The form. It draws what the kit's form metadata describes, so a new sing-box field needs no code here.
import * as kit from "./kit.js";
import { html, useEffect, useRef, useState } from "./preact.js";
import { paths } from "./icons.js";

export const TARGET = { target: "pasarguard-node" };

/** Filled by the app before each render: the config, its issues, and how to change it. */
export const store = { config: {}, issues: [], change() {}, shown: {}, reveal() {}, toast() {} };

export const pointer = (path) => path.map((key) => `/${String(key).replace(/~/g, "~0").replace(/\//g, "~1")}`).join("");
export const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
export const toList = (value) => (value === undefined || value === null || value === "" ? [] : Array.isArray(value) ? value : [value]);
export const isEmpty = (value) => value === undefined || value === "" || value === null || (Array.isArray(value) && value.length === 0);

export function setIn(root, path, value) {
  if (path.length === 0) return value;
  const [key, ...rest] = path;
  const copy = Array.isArray(root) ? [...root] : { ...(isObject(root) ? root : {}) };
  const next = setIn(copy[key], rest, value);
  if (next === undefined && !Array.isArray(copy)) delete copy[key];
  else copy[key] = next;
  return copy;
}
export const getIn = (root, path) => path.reduce((value, key) => value?.[key], root);

export const Icon = ({ name, size = 16 }) => html`<svg width=${size} height=${size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" dangerouslySetInnerHTML=${{ __html: paths[name] }} />`;

export const IconButton = ({ icon, label, ...rest }) => html`<button type="button" class="icon" aria-label=${label} title=${label} ...${rest}><${Icon} name=${icon} /></button>`;

export function CopyButton({ text, label = "Copy" }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setDone(true);
      setTimeout(() => setDone(false), 1600);
    } catch {
      store.toast("The browser did not allow copying. Select the text and copy it by hand.");
    }
  };
  return html`<button type="button" class="quiet" onClick=${copy}><${Icon} name=${done ? "check" : "copy"} />${done ? "Copied" : label}</button>`;
}

/** The suggestions of the kit name its functions. Here a button does that. */
export const adviceOf = (issue) => (issue.suggestion ?? "").replace(/[^.]*\bgenerate\w+\([^)]*\)\.?/g, "Use the dice button in the field.").trim();

const issuesAt = (path, deep) => {
  const at = pointer(path);
  return store.issues.filter((issue) => issue.path === at || (deep && issue.path.startsWith(`${at}/`)));
};

export function Issues({ path, deep = true, except = [] }) {
  const found = issuesAt(path, deep).filter((issue) => !except.some((name) => issue.path.startsWith(pointer([...path, name]))));
  return found.map((issue) => html`<p class=${`note ${issue.severity}`} key=${issue.code + issue.path}><${Icon} name=${issue.severity === "error" ? "circle-alert" : issue.severity === "warning" ? "triangle-alert" : "info"} size=${14} /><span>${issue.message} ${adviceOf(issue)}</span></p>`);
}

const TAGS = {
  inbound: (config) => [...(config.inbounds ?? []), ...(config.endpoints ?? [])],
  outbound: (config) => [...(config.outbounds ?? []), ...(config.endpoints ?? [])],
  dns_server: (config) => config.dns?.servers ?? [],
  rule_set: (config) => config.route?.rule_set ?? [],
  certificate_provider: (config) => config.certificate_providers ?? [],
  http_client: (config) => config.http_clients ?? [],
  network_namespace: (config) => config.network_namespaces ?? []
};
const tagsOf = (kind, own) => (TAGS[kind]?.(store.config) ?? []).flatMap((item) => toList(item.tag)).filter((tag) => tag !== own);

const WORDS = { "": "Default", tcp: "TCP", udp: "UDP", ws: "WebSocket", grpc: "gRPC", httpupgrade: "HTTPUpgrade", http: "HTTP", quic: "QUIC", "xtls-rprx-vision": "Vision (xtls-rprx-vision)", route: "Route", reject: "Block", sniff: "Detect protocol", "hijack-dns": "Answer DNS", resolve: "Look up address", "route-options": "Set options", bypass: "Bypass", predefined: "Fixed answer", tls: "TLS", dns: "DNS", stun: "STUN", bittorrent: "BitTorrent", dtls: "DTLS", ssh: "SSH", rdp: "RDP", ntp: "NTP" };
const wordOf = (value) => WORDS[value] ?? String(value);

const LABELS = { listen: "Listen address", listen_port: "Port", server: "Server address", server_port: "Server port", up_mbps: "Upload limit, Mbps", down_mbps: "Download limit, Mbps", obfs: "Obfuscation", alpn: "ALPN", uuid: "UUID", server_name: "Server name (SNI)", final: "Everything else goes to", outbound: "Send to", utls: "Browser fingerprint (uTLS)", ech: "Encrypted Client Hello (ECH)", short_id: "Short IDs", handshake: "Site to hide behind", url: "URL", private_key: "Private key", certificate_path: "Certificate file", key_path: "Key file" };
export const labelOf = (field) => LABELS[field.name] ?? field.label;

const ESSENTIAL = new Set("tag listen listen_port server server_port flow method password network uuid username version enabled server_name handshake private_key public_key short_id certificate_path key_path path service_name up_mbps down_mbps obfs congestion_control alpn outbounds default url interval outbound level final action fingerprint format address peers user rcode min_packet_size max_packet_size type mode rules".split(" "));

function Select({ id, value, options, onChange, empty = "Not set", disabled, tags }) {
  const known = options.map(String).includes(String(value ?? ""));
  return html`<span class="select"><select id=${id} disabled=${disabled} value=${String(value ?? "")} onChange=${(event) => onChange(options.find((item) => String(item) === event.target.value))}>
    ${!options.includes("") && html`<option value="">${empty}</option>`}
    ${!known && !isEmpty(value) && html`<option value=${String(value)}>${String(value)} (unknown)</option>`}
    ${options.map((item) => html`<option key=${item} value=${String(item)}>${tags ? item : wordOf(item)}</option>`)}
  </select><${Icon} name="chevron-down" /></span>`;
}

function Chips({ id, value, onChange, numeric, suggestions, generate, placeholder }) {
  const [text, setText] = useState("");
  const items = toList(value);
  const add = (raw) => {
    const parts = raw.split(/[\s,]+/).filter(Boolean).map((part) => (numeric && /^\d+$/.test(part) ? Number(part) : part));
    if (parts.length > 0) onChange([...items, ...parts.filter((part) => !items.includes(part))]);
    setText("");
  };
  return html`<div class="chips">
    ${items.map((item, index) => html`<span class="chip" key=${`${index}${item}`}>${String(item) || "(empty)"}<button type="button" aria-label=${`Remove ${item}`} onClick=${() => onChange(items.filter((_, other) => other !== index))}><${Icon} name="x" size=${13} /></button></span>`)}
    <input id=${id} list=${suggestions && `${id}-list`} value=${text} placeholder=${items.length === 0 ? placeholder ?? "Type and press Enter" : "Add"} spellcheck=${false} autocapitalize="off"
      onInput=${(event) => (/[\s,]$/.test(event.target.value) ? add(event.target.value) : setText(event.target.value))}
      onKeyDown=${(event) => {
        if (event.key === "Enter") { event.preventDefault(); add(text); }
        if (event.key === "Backspace" && text === "" && items.length > 0) onChange(items.slice(0, -1));
      }}
      onBlur=${() => text && add(text)} />
    ${generate && html`<${IconButton} icon="dices" label="Add a new random value" onClick=${() => onChange([...items, generate()])} />`}
    ${suggestions && html`<datalist id=${`${id}-list`}>${suggestions.map((item) => html`<option value=${item} />`)}</datalist>`}
  </div>`;
}

function Toggles({ options, value, onChange, label, tags }) {
  const items = toList(value);
  // A tag that no longer exists stays visible, so that it can be removed.
  const all = [...options, ...items.filter((item) => !options.includes(item))];
  if (all.length === 0) return html`<p class="hint">There is nothing to choose from yet.</p>`;
  return html`<div class="toggles" role="group" aria-label=${label}>${all.map((item) => html`<button type="button" key=${item} aria-pressed=${items.includes(item)} onClick=${() => onChange(items.includes(item) ? items.filter((other) => other !== item) : [...items, item])}>${tags ? item : wordOf(item)}</button>`)}</div>`;
}

function TextInput({ id, value, onChange, secret, generate, placeholder, suggestions, numeric, lazy }) {
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState();
  const shown = draft ?? (isObject(value) || Array.isArray(value) ? JSON.stringify(value) : value ?? "");
  const read = (raw) => (raw === "" ? undefined : numeric && /^-?\d+$/.test(raw) ? Number(raw) : raw);
  return html`<div class="input">
    <input id=${id} type=${secret && !open ? "password" : "text"} inputmode=${numeric ? "numeric" : undefined} value=${shown} placeholder=${placeholder} list=${suggestions && `${id}-list`} spellcheck=${false} autocapitalize="off" autocomplete="off"
      onInput=${(event) => (lazy ? setDraft(event.target.value) : onChange(read(event.target.value)))}
      onKeyDown=${(event) => lazy && event.key === "Enter" && event.target.blur()}
      onBlur=${() => { if (draft !== undefined) { onChange(read(draft.trim())); setDraft(undefined); } }} />
    ${secret && html`<${IconButton} icon=${open ? "eye-off" : "eye"} label=${open ? "Hide" : "Show"} onClick=${() => setOpen(!open)} />`}
    ${generate && html`<${IconButton} icon="dices" label="Generate a new one" onClick=${() => { onChange(generate()); setOpen(true); }} />`}
    ${suggestions && html`<datalist id=${`${id}-list`}>${suggestions.map((item) => html`<option value=${item} />`)}</datalist>`}
  </div>`;
}

export function JsonInput({ id, value, onChange, rows = 6 }) {
  const [draft, setDraft] = useState();
  const text = draft ?? (value === undefined ? "" : JSON.stringify(value, null, 2));
  let bad = false;
  if (draft) try { JSON.parse(draft); } catch { bad = true; }
  return html`<textarea id=${id} class="code" rows=${Math.min(24, Math.max(rows, text.split("\n").length))} spellcheck=${false} value=${text}
    onInput=${(event) => {
      setDraft(event.target.value);
      try { onChange(event.target.value.trim() === "" ? undefined : JSON.parse(event.target.value)); } catch { /* Not finished yet. */ }
    }}
    onBlur=${() => !bad && setDraft(undefined)} />${bad && html`<p class="note error"><${Icon} name="circle-alert" size=${14} /><span>This is not valid JSON yet, so it is not applied.</span></p>`}`;
}

function MapInput({ id, value, onChange }) {
  const rows = Object.entries(isObject(value) ? value : {});
  const write = (next) => onChange(next.length === 0 ? undefined : Object.fromEntries(next));
  return html`<div class="map">
    ${rows.map(([name, item], index) => html`<div key=${index}>
      <${TextInput} id=${`${id}-${index}`} lazy value=${name} placeholder="Name" onChange=${(text) => write(rows.map((row, other) => (other === index ? [text ?? "", row[1]] : row)))} />
      <${TextInput} id=${`${id}-${index}-value`} value=${Array.isArray(item) ? item.join(", ") : item} placeholder="Value" onChange=${(text) => write(rows.map((row, other) => (other === index ? [row[0], text ?? ""] : row)))} />
      <${IconButton} icon="x" label="Remove" onClick=${() => write(rows.filter((_, other) => other !== index))} />
    </div>`)}
    <button type="button" class="quiet" onClick=${() => write([...rows, [rows.some(([name]) => name === "") ? `Name-${rows.length + 1}` : "", ""]])}><${Icon} name="plus" />Add</button>
  </div>`;
}

/** The fields that matter now. A name can stand twice in the metadata, with other conditions. */
function visibleFields(fields, parent, entry) {
  const seen = new Set();
  return fields.filter((field) => {
    if (seen.has(field.name) || !kit.isFieldVisible(field, parent ?? {}, entry)) return false;
    seen.add(field.name);
    return true;
  });
}

/** A new object for a field, with the first type and with fresh keys. */
function freshObject(field, entry) {
  const value = {};
  for (const item of field.fields ?? []) {
    if (item.name === "enabled") value.enabled = true;
    else if (item.name === "type" && item.options) value.type = item.options.find((option) => option !== "");
  }
  for (const item of visibleFields(field.fields ?? [], value, entry)) {
    if (item.generate && !item.name.includes("private")) value[item.name] = item.multiple ? [kit.createFieldValue(item, entry)] : kit.createFieldValue(item, entry);
  }
  return value;
}

/** Fields in use and the usual ones. All others wait in a menu. */
export function Fields({ fields, value, path, entry, skip = [], addLabel = "Add a setting", bare, sections, beside }) {
  const parent = isObject(value) ? value : {};
  const at = pointer(path);
  const usable = visibleFields(fields, parent, entry).filter((field) => !skip.includes(field.name));
  const isShown = (field) => (!bare && ESSENTIAL.has(field.name)) || field.required || parent[field.name] !== undefined || store.shown[`${at}/${field.name}`] || issuesAt([...path, field.name], true).length > 0;
  const shown = usable.filter(isShown);
  const hidden = usable.filter((field) => !isShown(field) && !field.deprecated);
  const option = (field) => html`<option key=${field.name} value=${field.name}>${labelOf(field)}</option>`;
  return html`
    ${shown.length > 0 && html`<div class="fields">${shown.map((field, index) => html`<${Field} key=${`${at}/${field.name}`} field=${field} parent=${parent} path=${[...path, field.name]} entry=${entry} paired=${Boolean(beside)} optional=${!field.required && (bare || !ESSENTIAL.has(field.name))} />${index === 0 && beside}`)}</div>`}
    ${hidden.length > 0 && html`<span class="select more"><select aria-label=${addLabel} value="" onChange=${(event) => {
      const field = hidden.find((item) => item.name === event.target.value);
      event.target.value = "";
      if (!field) return;
      store.reveal(`${at}/${field.name}`);
      if (field.control === "switch") store.change([...path, field.name], true);
    }}><option value="">${addLabel}</option>${sections ? sections.map(([label, names]) => html`<optgroup key=${label} label=${label}>${hidden.filter((field) => names.includes(field.name)).map(option)}</optgroup>`) : hidden.map(option)}</select><${Icon} name="plus" /></span>`}`;
}

function Field({ field, parent, path, entry, optional, paired }) {
  const id = `f${pointer(path).replace(/[^\w-]/g, "-")}`;
  const value = parent[field.name];
  const set = (next) => store.change(path, isEmpty(next) ? undefined : next);
  const label = labelOf(field);
  const at = pointer(path);
  const clear = () => { store.change(path, undefined); store.reveal(at, false); };
  const remove = optional && html`<${IconButton} icon="x" label=${`Remove ${label}`} onClick=${clear} />`;
  const generate = field.generate && (() => kit.createFieldValue(field, entry));
  const placeholder = field.default ? `${field.default} (default)` : undefined;
  const hasShorthand = field.shorthand && !isObject(value);

  if (field.control === "switch") {
    return html`<div class="field switch" data-path=${at}><label for=${id}>${label}</label><span><input id=${id} type="checkbox" role="switch" checked=${value === true} onChange=${(event) => store.change(path, event.target.checked ? true : optional ? false : undefined)} />${remove}</span><${Issues} path=${path} /></div>`;
  }
  if (field.control === "object" && !hasShorthand) return html`<${ObjectField} ...${{ field, value, path, entry, label, remove, at }} />`;
  if (field.control === "list") return html`<${ListField} ...${{ field, value, path, entry, label, remove, at }} />`;

  const wide = (field.name === "tag" && !paired) || (field.multiple && field.reference) || field.control === "textarea" || field.control === "json" || field.control === "map" || (field.multiple && field.control !== "select" && field.name !== "alpn" && field.name !== "short_id");
  const control = () => {
    if (field.reference && field.multiple) return html`<${Toggles} tags label=${label} options=${tagsOf(field.reference, entry.tag)} value=${value} onChange=${set} />`;
    if (field.reference) return html`<${Select} tags id=${id} value=${value} options=${tagsOf(field.reference, entry.tag)} onChange=${set} />`;
    if (field.control === "select" && field.multiple) return html`<${Toggles} label=${label} options=${(field.options ?? []).filter((item) => item !== "")} value=${value} onChange=${set} />`;
    if (field.control === "select") return html`<${Select} id=${id} value=${value} options=${field.options ?? []} empty=${placeholder} onChange=${set} />`;
    if (field.control === "textarea") return html`<textarea id=${id} class="code" rows="4" spellcheck=${false} value=${toList(value).join("\n")} onInput=${(event) => set(field.multiple ? event.target.value.split("\n") : event.target.value)} />`;
    if (field.control === "json") return html`<${JsonInput} id=${id} value=${value} onChange=${set} />`;
    if (field.control === "map") return html`<${MapInput} id=${id} value=${value} onChange=${set} />`;
    if (field.multiple) return html`<${Chips} id=${id} value=${value} numeric=${field.control === "number"} suggestions=${field.suggestions} generate=${generate} placeholder=${placeholder} onChange=${set} />`;
    return html`<${TextInput} id=${id} value=${value} numeric=${field.control === "number"} secret=${field.secret} suggestions=${field.suggestions ?? (field.options ? field.options : undefined)} generate=${generate} placeholder=${placeholder} lazy=${field.name === "tag"} onChange=${set} />`;
  };
  return html`<div class=${`field${wide ? " wide" : ""}`} data-path=${at}>
    <div class="label"><label for=${id}>${label}</label>${field.deprecated && html`<span class="hint">Outdated</span>`}${remove}</div>
    ${control()}
    ${field.name === "private_key" && path.includes("reality") && html`<${PublicKey} value=${value} />`}
    <${Issues} path=${path} />
  </div>`;
}

function PublicKey({ value }) {
  const key = typeof value === "string" ? kit.getRealityPublicKey(value) : undefined;
  return key ? html`<p class="hint copyable">Public key for clients: <code>${key}</code></p>` : null;
}

function ObjectField({ field, value, path, entry, label, remove, at }) {
  const known = field.fields ?? [];
  const hasSwitch = known.some((item) => item.name === "enabled");
  const isOn = hasSwitch ? value?.enabled === true : value !== undefined || field.required;
  const id = `f${at.replace(/[^\w-]/g, "-")}`;
  if (field.reference && !isObject(value)) return html`<div class="field" data-path=${at}><div class="label"><label for=${id}>${label}</label>${remove}</div><${Select} tags id=${id} value=${value} options=${tagsOf(field.reference)} onChange=${(next) => store.change(path, next)} /><${Issues} path=${path} /></div>`;
  const turn = () => store.change(path, isOn ? undefined : freshObject(field, entry));
  return html`<fieldset class=${`field wide object${isOn ? "" : " off"}`} data-path=${at}>
    <legend>${label}</legend>
    <div class="turn">${hasSwitch ? html`<input type="checkbox" role="switch" aria-label=${label} checked=${isOn} onChange=${turn} />` : field.required ? null : isOn ? html`<${IconButton} icon="x" label=${`Remove ${label}`} onClick=${turn} />` : html`<button type="button" class="quiet" onClick=${turn}><${Icon} name="plus" />Set up</button>`}</div>
    <${Issues} path=${path} deep=${!isOn} />
    ${isOn && (known.length > 0 ? html`<${Fields} fields=${known} value=${value} path=${path} entry=${entry} skip=${["enabled"]} />` : html`<${JsonInput} id=${id} value=${value} onChange=${(next) => store.change(path, next)} />`)}
  </fieldset>`;
}

function ListField({ field, value, path, entry, label, remove, at }) {
  const items = toList(value);
  const nameOf = (item, index) => item?.name || item?.username || item?.tag || item?.address || `${index + 1}`;
  const add = () => store.change(path, [...items, freshObject(field, entry)]);
  return html`<fieldset class="field wide object" data-path=${at}>
    <legend>${label}</legend>
    <div class="turn"><button type="button" class="quiet" onClick=${add}><${Icon} name="plus" />Add</button>${remove}</div>
    <${Issues} path=${path} deep=${false} />
    ${items.map((item, index) => html`<details class="row" key=${index} open=${items.length < 3}><summary><${Icon} name="chevron-down" />${String(nameOf(item, index))}<${IconButton} icon="trash-2" label="Remove" onClick=${(event) => { event.preventDefault(); store.change(path, items.length === 1 ? undefined : items.filter((_, other) => other !== index)); }} /></summary>
      ${field.fields ? html`<${Fields} fields=${field.fields} value=${item} path=${[...path, index]} entry=${entry} />` : html`<${JsonInput} id=${`${at}-${index}`} value=${item} onChange=${(next) => store.change([...path, index], next ?? {})} />`}
    </details>`)}
  </fieldset>`;
}

/** A choice that is not a field of its own in sing-box, such as TLS or REALITY. */
export function Choice({ id, label, options, value, onChange, children, wide }) {
  const groups = options.some((option) => option[2]) ? [...new Set(options.map((option) => option[2]))] : undefined;
  const draw = ([key, text]) => html`<option key=${key} value=${key}>${text}</option>`;
  return html`<div class=${`field${wide ? " wide" : ""}`}><div class="label"><label for=${id}>${label}</label></div>
    <span class="select"><select id=${id} value=${value} onChange=${(event) => onChange(event.target.value)}>${groups ? groups.map((group) => html`<optgroup key=${group} label=${group}>${options.filter((option) => option[2] === group).map(draw)}</optgroup>`) : options.map(draw)}</select><${Icon} name="chevron-down" /></span>${children}</div>`;
}

/** TLS, REALITY or nothing: one choice for what are two switches in sing-box. */
function TlsGroup({ field, entry, path, form, side }) {
  const kept = useRef({});
  const tls = isObject(entry.tls) ? entry.tls : undefined;
  const canReality = visibleFields(field.fields ?? [], { enabled: true }, entry).some((item) => item.name === "reality");
  const mode = tls?.enabled !== true ? "off" : tls.reality?.enabled === true ? "reality" : "tls";
  const choose = (next) => {
    kept.current[mode] = entry.tls;
    let value = kept.current[next];
    if (value === undefined && next !== "off") {
      const name = tls?.server_name ?? "example.com";
      if (side === "inbound") value = next === "reality" ? kit.createPresetInbound("vless-reality", TARGET).tls : kit.createPresetInbound("vless-ws", { ...TARGET, serverName: name }).tls;
      else value = { enabled: true, server_name: name, utls: { enabled: true, fingerprint: "chrome" }, ...(next === "reality" ? { reality: { enabled: true, public_key: "", short_id: "" } } : {}) };
    }
    if (next === "off") value = undefined;
    store.replace(path, kit.dropHiddenFields(form, setIn(entry, ["tls"], value)));
  };
  const known = field.fields ?? [];
  const reality = known.find((item) => item.name === "reality");
  return html`
    <${Choice} wide id="tls-mode" label="Security type" value=${mode} onChange=${choose} options=${[["off", "None"], ["tls", "TLS"], ...(canReality || mode === "reality" ? [["reality", "REALITY"]] : [])]} />
    <${Issues} path=${[...path, "tls"]} deep=${mode === "off"} />
    ${mode !== "off" && html`<${Fields} fields=${known} value=${tls} path=${[...path, "tls"]} entry=${entry} skip=${["enabled", "reality"]} addLabel="Add a TLS setting" />`}
    ${mode === "reality" && html`<div data-path=${pointer([...path, "tls", "reality"])}><${Issues} path=${[...path, "tls", "reality"]} deep=${false} /><${Fields} fields=${reality?.fields ?? []} value=${tls.reality} path=${[...path, "tls", "reality"]} entry=${entry} skip=${["enabled"]} addLabel="Add a REALITY setting" /></div>`}`;
}

function TransportGroup({ field, entry, path, form }) {
  const kept = useRef({});
  const type = entry.transport?.type ?? "";
  const types = (field.fields ?? []).find((item) => item.name === "type")?.options ?? [];
  const choose = (next) => {
    kept.current[type] = entry.transport;
    const value = next === "" ? undefined : kept.current[next] ?? { type: next, ...(next === "grpc" ? { service_name: "grpc" } : next === "quic" ? {} : { path: `/${next}` }) };
    store.replace(path, kit.dropHiddenFields(form, setIn(entry, ["transport"], value)));
  };
  return html`
    <${Choice} wide id="transport-type" label="Transport type" value=${type} onChange=${choose} options=${[["", "Plain TCP"], ...types.filter((item) => item !== "").map((item) => [item, wordOf(item)])]} />
    <${Issues} path=${[...path, "transport"]} deep=${type === ""} />
    ${type !== "" && html`<${Fields} fields=${field.fields ?? []} value=${entry.transport} path=${[...path, "transport"]} entry=${entry} skip=${["type"]} />`}`;
}

const HEADS = { transport: ["route", "Transport"], tls: ["shield", "Security"], users: ["users", "Users"], when: ["waypoints", "When"], action: ["arrow-up-from-line", "Then"] };
const WHEN = "Every kind of condition must match. Domains and IP addresses count as one kind: any of them is enough.";

export function Form({ form, entry, path, kind, beside }) {
  const isRule = kind === "rule" || kind === "dnsrule";
  return html`<div class="form">${form.groups.map((group, at) => {
    const single = group.fields.length === 1 && group.fields[0].control === "object" && group.fields[0].name === group.id ? group.fields[0] : undefined;
    const skip = isRule ? (entry.type === "logical" ? [] : ["type", "mode", "rules"]) : ["type"];
    const names = group.fields.map((field) => field.name);
    const used = names.filter((name) => entry[name] !== undefined && !skip.includes(name));
    const hasIssue = names.some((name) => issuesAt([...path, name], true).length > 0);
    if (group.fields.every((field) => skip.includes(field.name))) return null;
    const alwaysTls = kind === "dnsserver" && single && group.id === "tls";
    const body = html`${group.id === "when" && html`<p class="hint">${used.length === 0 && entry.type !== "logical" ? "No conditions, so this applies to all traffic." : WHEN}</p>`}${
      alwaysTls
        ? html`<p class="hint">Always on for this kind of server.</p><${Issues} path=${[...path, "tls"]} deep=${false} /><${Fields} fields=${single.fields.map((field) => ({ ...field, visibleWhen: field.visibleWhen?.filter((condition) => condition.path.join() !== "enabled") }))} value=${entry.tls} path=${[...path, "tls"]} entry=${entry} skip=${["enabled", "reality"]} bare addLabel="Add a TLS setting" />`
      : single && group.id === "tls" && single.fields?.some((field) => field.name === "enabled")
        ? html`<${TlsGroup} field=${single} entry=${entry} path=${path} form=${form} side=${kind} />`
        : single && group.id === "transport"
          ? html`<${TransportGroup} field=${single} entry=${entry} path=${path} form=${form} />`
          : html`<${Fields} fields=${group.fields} value=${entry} path=${path} entry=${entry} skip=${skip} bare=${isRule && group.id !== "action"} sections=${group.sections} beside=${at === 0 ? beside : undefined} addLabel=${group.id === "when" ? "Add a condition" : "Add a setting"} />`
    }`;
    if (group.advanced || group.id === "multiplex") {
      return html`<details class="group" key=${group.id} open=${hasIssue || undefined}><summary><h3>${group.label}</h3><span class="hint">${used.length > 0 ? `${used.length} set` : "Defaults"}</span><${Icon} name="chevron-down" /></summary><div class="body">${body}</div></details>`;
    }
    const [icon, title] = HEADS[group.id] ?? [];
    return html`<section class=${`group${title && at > 0 ? " ruled" : ""}`} key=${group.id}>${title && html`<h3><${Icon} name=${icon} />${title}</h3>`}<div class="body">${body}
      ${form.managedUsers && group.id === "general" && html`<p class="hint">The panel adds the users of this inbound.</p>`}</div></section>`;
  })}</div>`;
}
