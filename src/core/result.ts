import type { Issue } from "./types.js";

export type Result<T> =
  | { readonly ok: true; readonly value: T; readonly warnings: Issue[] }
  | { readonly ok: false; readonly errors: Issue[]; readonly warnings: Issue[] };

export function issuesToResult<T>(value: T, issues: readonly Issue[]): Result<T> {
  const errors = issues.filter((issue) => issue.severity === "error");
  const warnings = issues.filter((issue) => issue.severity !== "error");
  return errors.length > 0 ? { ok: false, errors, warnings } : { ok: true, value, warnings };
}
