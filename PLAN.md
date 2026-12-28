# Plan: @pasarguard/singbox-config-kit

The sing-box counterpart of `@pasarguard/xray-config-kit`: generate, validate, import, analyze and export sing-box JSON in the browser.

**Status: all eight phases are done.** "What turned out differently" lists where the result differs from the plan.

## What turned out differently

- **The schema is not complete.** It leaves out fields that sing-box still reads, such as `domain_strategy` and inline `acme`. The first look said it never rejects a config the program accepts, which is wrong for these. The kit has a list of them and reports them as deprecated.
- **A second way to read DNS rules.** Since 1.14 a single rule with `query_type`, `ip_version` or a response field changes how sing-box reads all DNS rules, and refuses the older address filters next to it. The validator checks this, and the migration converts such rules only when it has to.
- **Errors include what fails at the start,** not only at `sing-box check`. Missing rule sets, for example, only show when it starts.
- **No zod and no profile layer.** The validator works on the upstream schema.
- **Facts from the docs, not their text.** The manifest has defaults, versions and "required", and links to the page. The docs are GPL, and the kit also has a commercial license.
- **No ECH key generator.** It needs HPKE key encoding that is not worth its size here. `sing-box generate ech-keypair` makes one.
- **TUIC without ALPN.** Clients must not offer one then. The panel offers h3, so the exporter differs from the panel here on purpose.
- **Checked by chance too.** Test configs with random changes found gaps that the planned cases missed, such as references of the SSM API. Those are cases now.
- **Added:** DNS rule forms, `dropHiddenFields`, notes about settings that work on one system only, and a real traffic test for every share link.

## What the first look showed

Measured with sing-box v1.14.10 (the version node-pro embeds) and node-pro's build tags.

- **sing-box describes itself.** Since 1.14.0 `sing-box schema` prints an exact JSON Schema of the build: 91 definitions, 2,849 properties, 171 KB minified, 13 KB gzipped. The Xray kit has to parse Go source with regular expressions for this. We do not.
- **References are machine readable.** 166 fields carry `x-tag-reference` (inbound, outbound, dns_server, rule_set, http_client, certificate_provider, network_namespace).
- **The schema is reliable but not enough.** 44 test configs, schema against `sing-box check`:
  - 28 same verdict, and the schema never rejected a config the binary accepts
  - 16 rejected only by the binary: duplicate tags, missing references, key lengths, REALITY keys, missing TLS or certificate, bad CIDR, regular expression or listen address
  - Several configs pass both and still do not work, or not as meant: two TCP inbounds on one port, a rule with an unknown rule set or inbound, an unknown inbound detour, Vision over WebSocket or without TLS
- **Gaps in the schema:** no descriptions, no defaults, no deprecation marks. These come from upstream's docs, `docs/migration.md` and `experimental/deprecated`.
- `"flow"` on a VLESS inbound is an addition of node-pro. Plain sing-box rejects it, so the kit needs a node mode and a plain mode.

## Design decisions

1. **Work on native sing-box JSON. No `Profile` layer.** The Xray kit converts to its own model and compiles it back. sing-box JSON is already flat and typed by `type`, and the panel stores it as is. Without a second model an import cannot lose fields.
2. **The upstream schema is the source for fields, types and enums.** Types, field lists and form metadata are generated from it. Hand-written code covers only what the schema cannot express.
3. **A small validator of our own** for the keywords upstream uses. It picks the union branch by `type`, so an error names the field instead of "no branch matched". No `eval`, so it works under a strict Content Security Policy.
4. **Names and result shapes follow the Xray kit** (`Issue`, `create…`, `validate…`, `import…`, `explain…`, `diff…`), with the code prefix `SBK_`, so the panel can treat both alike.
5. **Versions:** v1.14.10 (node) and v1.14.11 (latest). Another version is one config line and one command.
6. **Plain or node target:** `target: "sing-box" | "pasarguard-node"`.

## Public API

| Group | Functions |
| --- | --- |
| Validate | `validateSingboxConfig(config, { version, target, excludedInbounds })`, `validateInboundDraft`, `validateOutboundDraft`, `validateRouteRuleDraft` |
| Create | `createDefaultSingboxConfig`, `createDefaultInbound(type)`, `createDefaultOutbound(type)`, `createDefaultRouteRule`, `singboxPresets`, `addInbound` |
| Generate | REALITY key pair, short id, Shadowsocks 2022 key, UUID, password, WireGuard key pair |
| Import | `importSingboxConfig` (text with comments, or an object), `migrateSingboxConfig` |
| Analyze | `analyzeConfig`, `explainConfig`, `diffConfigs`, `getLiveApplyImpact` |
| Export | `inboundToOutbound`, `outboundToUri`, `uriToOutbound`, `generateClientConfig`, `generateSubscription` |
| Forms | `getInboundFormMetadata`, `getOutboundFormMetadata`, `getEndpointFormMetadata`, `getRouteRuleFormMetadata`, `getDnsServerFormMetadata`, `getDnsRuleFormMetadata`, `isFieldVisible`, `dropHiddenFields` |
| PasarGuard | `managedInboundTypes`, `getUserLogin(inbound, proxySettings)`, `getExcludedInbounds`, node checks |
| `/node` | `checkSingboxConfig` runs the real binary. Never part of the browser entry |

## Validation layers

1. **Schema:** unknown fields, types, enums, ranges.
2. **References:** driven by `x-tag-reference`, plus tag uniqueness and outbound group cycles.
3. **Values:** CIDR, listen address, duration, regular expression, Shadowsocks 2022 key length, REALITY key and short id, AnyTLS padding.
4. **Protocol rules:** TLS needed, certificate source, Vision conditions, h3 ALPN for hysteria2 and tuic, port conflicts with TCP and UDP kept apart.
5. **PasarGuard node (target only):** tag required and without `,` or `<=>`, no static users on managed inbounds, multi-user Shadowsocks methods, `flow` values, supported transports.
6. **Deprecations:** a warning with the version of removal and the replacement.

What the binary rejects at the check or at the start is an error. What it accepts but cannot work is a warning, with an explanation.

## Phases

Each phase ends with passing tests, a commit and a push.

| # | Phase | Done when |
| --- | --- | --- |
| 1 | Repository set-up as in the Xray kit; generator script that builds sing-box, dumps the schema and writes manifest, types and deprecations | A second run changes nothing; counts match the schema |
| 2 | Schema validator and issues | Same verdict as a reference JSON Schema validator on all fixtures |
| 3 | Layers 2 to 6 | The 44 spike configs and the JSON examples in sing-box's docs agree with the binary, or the difference is listed with a reason |
| 4 | Defaults, keys, the nine panel presets | Every default and preset passes `sing-box check` |
| 5 | Import, migration, diff, explain, live-apply impact | Lossless round trip; migrated 1.11 to 1.13 samples pass the binary |
| 6 | Exporters | Output equals panel-pro's for the protocols the panel offers; links survive a round trip |
| 7 | Form metadata | Every inbound, outbound and endpoint type of the manifest has fields, groups, defaults and conditions |
| 8 | Traffic tests, browser bundle check, README, CI, critical review of the whole diff | Each preset carries data from a client to a server through the exported config |

## Not part of this work

- The visual editor in the panel. It follows once the kit is released: npm release, a `core-kit/singbox` entry, then the editor page in place of today's JSON editor.
- npm publishing, making the repository public, changes to the other repositories.
- Configs for sing-box clients older than 1.14, beyond what the panel's subscriptions already do.

## Risks

- **Upstream may change its schema format.** The generator fails on a keyword it does not know instead of skipping it.
- **Go and JavaScript regular expressions differ.** A pattern only JavaScript rejects is a warning, not an error.
- **Agreement with the panel can drift.** The exporter fixtures are produced by panel-pro's own code, and the README says how to renew them.
