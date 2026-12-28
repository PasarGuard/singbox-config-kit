import { makeIssue } from "../core/issues.js";
import type { Issue, IssueCategory, JsonObject, SingboxTarget } from "../core/types.js";
import type { SingboxRelease } from "../singbox/schema-types.js";

export type Finding = {
  readonly code: string;
  readonly path: string;
  readonly message: string;
  readonly suggestion?: string;
  readonly category?: IssueCategory;
  readonly url?: string;
};

/** Collects findings. An error is what sing-box refuses, at the check or at the start. A warning is what it accepts but should be looked at. */
export class Report {
  readonly issues: Issue[] = [];

  error(finding: Finding): void {
    this.issues.push(makeIssue({ severity: "error", category: "semantic", ...finding }));
  }

  warn(finding: Finding): void {
    this.issues.push(makeIssue({ severity: "warning", category: "semantic", ...finding }));
  }

  info(finding: Finding): void {
    this.issues.push(makeIssue({ severity: "info", category: "semantic", ...finding }));
  }
}

export type ValidationContext = {
  readonly config: JsonObject;
  readonly target: SingboxTarget;
  readonly release: SingboxRelease;
  readonly excludedInbounds: ReadonlySet<string>;
  readonly report: Report;
};
