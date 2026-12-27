import type { Issue } from "./types.js";

export function makeIssue(input: Issue): Issue {
  return { ...input, path: input.path === "" ? "/" : input.path };
}

export function hasErrors(issues: readonly Issue[]): boolean {
  return issues.some((issue) => issue.severity === "error");
}

const ORDER = { error: 0, warning: 1, info: 2 } as const;

/** Errors first, and no finding twice. */
export function sortIssues(issues: readonly Issue[]): Issue[] {
  const seen = new Set<string>();
  return issues
    .filter((issue) => {
      const key = `${issue.code} ${issue.path} ${issue.message}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((left, right) => ORDER[left.severity] - ORDER[right.severity]);
}
