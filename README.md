# PasarGuard sing-box Config Kit

Browser-safe TypeScript helpers for generating, validating, importing, analyzing, and exporting sing-box configuration JSON. The sing-box counterpart of `@pasarguard/xray-config-kit`.

- Works on native sing-box JSON. There is no model in between, so nothing gets lost.
- The settings, types and form fields come from sing-box itself: since 1.14 it prints a JSON Schema of its config.
- Knows sing-box **1.14.10**, which node-pro embeds, and **1.14.11**.
- Runs under a strict Content Security Policy. No `eval`, and two small dependencies.

## Use

```ts
import { addInbound, createDefaultSingboxConfig, importSingboxConfig, validateSingboxConfig } from "@pasarguard/singbox-config-kit";

// A complete core for a node, with fresh keys.
let config = createDefaultSingboxConfig({ preset: "vless-reality" });
config = addInbound(config, "hysteria2", { target: "pasarguard-node" });

const issues = validateSingboxConfig(config, { target: "pasarguard-node" });
// [{ code: "SBK_…", severity: "error" | "warning" | "info", path: "/inbounds/0/tls", message, suggestion }]

// Text with comments and wrong spelling of names. With `migrate` also configs for older versions.
const { config: imported, changes, issues: problems } = importSingboxConfig(text, { migrate: true });
```

An **error** is what sing-box refuses when it checks or starts a config. A **warning** is what it accepts, but does not work, is unsafe or will be removed. The kit says in `suggestion` what to do.

### Targets

`target: "sing-box"` is the plain program and the default. `target: "pasarguard-node"` adds the rules of node-pro and the panel: a tag on every inbound, no users where the panel adds them, supported transports, and node-pro's own `flow` on VLESS inbounds, which the plain program refuses.

### Clients and subscriptions

```ts
import { generateClientConfig, getUserLogin, inboundToOutbound, outboundToUri, uriToOutbound } from "@pasarguard/singbox-config-kit";

const login = getUserLogin(inbound, user.proxy_settings);
const outbound = login && inboundToOutbound(inbound, login, { address: "vpn.example.com", tag: "My server" });
if (outbound?.ok) {
  outboundToUri(outbound.value); // vless://…
  generateClientConfig([outbound.value]); // a whole config, for all traffic of a device
}
```

Links: vless, vmess, trojan, ss, hysteria2, hysteria, tuic, anytls, naive, socks5 and http. A warning names each setting that a link cannot carry.

### Changes and their cost

```ts
getLiveApplyImpact(before, after);
// { mode: "live", disconnects: ["vless-in"], reasons: […] }
```

`none`: nothing to do. `live`: node-pro applies it, and only users of the listed inbounds reconnect. `restart`: everyone does.

### Forms

```ts
const form = getInboundFormMetadata("vless", { target: "pasarguard-node" });
form.groups; // General, Protocol, Transport, TLS, Multiplex, Listen options (advanced)
isFieldVisible(field, parentObject, inbound);
dropHiddenFields(form, inbound);
```

There are forms for all inbounds, outbounds, endpoints and DNS servers, and for route and DNS rules. A field has its control, options, default, the version that added it, and the conditions under which it matters.

### On a server

```ts
import { checkSingboxConfig } from "@pasarguard/singbox-config-kit/node";

await checkSingboxConfig(config); // asks the real program, from SINGBOX_BINARY or PATH
```

## Exports

| Import | Content |
| --- | --- |
| `@pasarguard/singbox-config-kit`, `/frontend` | Everything but `/node` |
| `/schema` | The JSON Schema, releases, deprecations and facts from the docs |
| `/generators` | Keys, passwords and defaults for every type |
| `/presets` | The nine ready-made inbounds of the panel |
| `/exporters`, `/exporters/uris` | Client configs, subscriptions and share links |
| `/forms` | Form fields |
| `/pasarguard` | Which inbounds the panel manages, and the logins of its users |
| `/node` | The real program. For servers only |

## Playground

`playground/` is a visual editor for a whole core, made only of what the kit knows: forms, checks, client links and what saving would do to connected users. It runs in the browser with sample data and is not part of the package.

```bash
bun run playground
```

It contains [Preact with htm](https://github.com/developit/htm) (MIT, Apache-2.0), icons from [Lucide](https://lucide.dev) (ISC) and the font [Inter](https://rsms.me/inter/) (OFL).

## Known limits

- The kit cannot see files of the server, such as a missing certificate or local rule set.
- It asks for the documented spelling of names. sing-box itself ignores the case of most. The importer corrects it.
- sing-box accepts regular expressions of Go. What JavaScript cannot check is left to sing-box.
- ShadowTLS inbounds have no client export, because their client is a chain of two outbounds.
- For sing-box older than 1.14 there is no validation, only the migration of old configs.

## Work on the kit

```bash
bun install
bun run typecheck
bun run build
bun test
```

The tests that need the real program are skipped without it. Building it needs Go:

```bash
scripts/build-singbox.sh v1.14.11 /tmp/sing-box
```

```bash
SINGBOX_BINARY=/tmp/sing-box bun test
```

They judge several hundred configs with the kit and with sing-box, and send data through every preset, transport and share link.

**A new sing-box release:** add it to `singbox-parity.config.ts` and run `bun run generate`. The first release in the list is the one node-pro embeds. The generator stops at anything in the schema that the kit does not know.

**After changes to subscriptions or core checks in the panel:** renew the reference with `scripts/panel-fixtures.py` and compare the checks with `scripts/panel-verdicts.py`. Both say at the top how to run them.

## License

[AGPL-3.0](LICENSE), or a [commercial license](COMMERCIAL_LICENSE.md). The kit contains facts about sing-box, but no code or text of it.
