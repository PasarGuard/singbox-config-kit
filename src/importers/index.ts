import type { SingboxConfig } from "../core/generated-types.js";
import { hasErrors, makeIssue } from "../core/issues.js";
import { asString, cloneJson, getAtPointer, isJsonObject, joinPointer } from "../core/json.js";
import { parseJsonc } from "../core/jsonc.js";
import type { Issue, JsonObject, JsonValue, ValidateOptions } from "../core/types.js";
import { sectionItems } from "../singbox/access.js";
import { validateSingboxConfig } from "../validate/index.js";
import { migrateSingboxConfig } from "./migrate.js";

export { migrateSingboxConfig } from "./migrate.js";
export type { MigrationResult } from "./migrate.js";

export type ImportOptions = ValidateOptions & {
  /** Rewrites what newer versions removed or deprecated. Off by default, so that nothing changes unasked. */
  readonly migrate?: boolean;
};

export type ImportResult = {
  /** Whether sing-box would take the config. It is there even when it has errors, so that it can be edited. */
  readonly ok: boolean;
  /** Missing only when the text is not JSON, or not an object. */
  readonly config?: SingboxConfig;
  readonly issues: Issue[];
  /** What was rewritten on the way. */
  readonly changes: Issue[];
};

const problem = (code: string, message: string, suggestion?: string): Issue => makeIssue({ code, severity: "error", category: "import", path: "/", message, ...(suggestion ? { suggestion } : {}) });

/** Reads a config from text, with or without comments, or from an object. No field gets lost, also none the kit does not know. */
export function importSingboxConfig(input: string | JsonValue | SingboxConfig, options: ImportOptions = {}): ImportResult {
  const issues: Issue[] = [];
  let value: JsonValue;
  if (typeof input === "string") {
    const parsed = parseJsonc(input);
    if (parsed.error || parsed.value === undefined) {
      const { message = "The text is empty", line = 1, column = 1 } = parsed.error ?? {};
      return { ok: false, issues: [problem("SBK_IMPORT_SYNTAX", `Line ${line}, column ${column}: ${message}.`)], changes: [] };
    }
    value = parsed.value;
    for (const path of parsed.duplicates) {
      issues.push(makeIssue({ code: "SBK_IMPORT_DUPLICATE_KEY", severity: "warning", category: "import", path, message: "This name stands here twice. sing-box uses the last one.", suggestion: "Remove one of them." }));
    }
  } else value = cloneJson(input as JsonValue);
  if (!isJsonObject(value)) return { ok: false, issues: [...issues, problem("SBK_SCHEMA_TYPE", "A sing-box config is a JSON object.")], changes: [] };
  if (isXrayConfig(value)) return { ok: false, issues: [...issues, problem("SBK_IMPORT_XRAY", "This is an Xray config.", "Use it in a core of the type Xray.")], changes: [] };

  const changes = renameKeys(value, options);
  let config = value as SingboxConfig;
  if (options.migrate) {
    const migrated = migrateSingboxConfig(config);
    config = migrated.config;
    changes.push(...migrated.changes);
  }
  issues.push(...validateSingboxConfig(config, options));
  return { ok: !hasErrors(issues), config, issues, changes };
}

/** Xray says `protocol` where sing-box says `type`. */
function isXrayConfig(config: JsonObject): boolean {
  const items = ["inbounds", "outbounds"].flatMap((section) => sectionItems(config, section));
  return items.length > 0 && items.every(([, item]) => asString(item.protocol) !== "" && item.type === undefined);
}

/** Objects whose names are data, such as HTTP headers. */
const FREE_NAMES: ReadonlySet<string> = new Set(["headers", "predefined"]);

/** sing-box does not care about capitals in names, everything else does. The names get the form of the docs. */
function renameKeys(config: JsonObject, options: ValidateOptions): Issue[] {
  const changes: Issue[] = [];
  const rename = (parent: JsonObject, name: string, known: string, path: string): void => {
    const entries = Object.entries(parent);
    const draft = parent as Record<string, JsonValue | undefined>;
    for (const [key] of entries) delete draft[key];
    for (const [key, item] of entries) draft[key === name ? known : key] = item;
    changes.push(makeIssue({ code: "SBK_IMPORT_KEY_CASE", severity: "info", category: "import", path, message: `"${name}" is written "${known}" now.` }));
  };
  // Which names an object may have depends on these two.
  const findKinds = (value: JsonValue | undefined, path: string): void => {
    if (Array.isArray(value)) for (const [index, item] of (value as readonly JsonValue[]).entries()) findKinds(item, joinPointer(path, index));
    if (!isJsonObject(value)) return;
    for (const known of ["type", "action"]) {
      const name = Object.keys(value).find((key) => key.toLowerCase() === known);
      if (name !== undefined && !Object.hasOwn(value, known)) rename(value, name, known, joinPointer(path, name));
    }
    for (const [name, item] of Object.entries(value)) if (!FREE_NAMES.has(name.toLowerCase())) findKinds(item, joinPointer(path, name));
  };
  findKinds(config, "");
  // Behind a renamed name there may be more, which the check could not see before.
  for (let round = 0; round < 8; round += 1) {
    let renamed = false;
    for (const issue of validateSingboxConfig(config, options)) {
      const known = issue.code === "SBK_SCHEMA_UNKNOWN_FIELD" ? /^Did you mean "(.+)"\?$/.exec(issue.suggestion ?? "")?.[1] : undefined;
      const slash = issue.path.lastIndexOf("/");
      const name = issue.path.slice(slash + 1);
      const parent = getAtPointer(config, issue.path.slice(0, slash));
      if (known === undefined || known.toLowerCase() !== name.toLowerCase() || !isJsonObject(parent) || Object.hasOwn(parent, known)) continue;
      rename(parent, name, known, issue.path);
      renamed = true;
    }
    if (!renamed) break;
  }
  return changes;
}
