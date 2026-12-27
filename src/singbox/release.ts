import { makeIssue } from "../core/issues.js";
import type { Issue, VersionOptions } from "../core/types.js";
import { singboxManifest } from "./manifest.js";
import { singboxSchemas } from "./schema-data.js";
import type { SchemaNode, SingboxRelease } from "./schema-types.js";

function numbers(version: string): number[] {
  return version.split("-")[0]?.split(".").map(Number) ?? [];
}

/** Negative when `left` is older. Pre-release suffixes are ignored. */
export function compareVersions(left: string, right: string): number {
  const [a, b] = [numbers(left), numbers(right)];
  for (let index = 0; index < 3; index += 1) {
    const difference = (a[index] ?? 0) - (b[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

export function getSingboxReleases(): readonly SingboxRelease[] {
  return singboxManifest.releases;
}

export type ReleaseResolution = { readonly release: SingboxRelease; readonly issue?: Issue };

/** The release of a version. An unknown version gets the closest known one that is not newer, and a warning. */
export function resolveSingboxRelease({ version }: VersionOptions = {}): ReleaseResolution {
  const releases = singboxManifest.releases;
  const newest = releases.at(-1) as SingboxRelease;
  if (version === undefined || version === "") return { release: newest };
  const wanted = version.replace(/^v/, "");
  const exact = releases.find((release) => release.version === wanted);
  if (exact) return { release: exact };
  const release = releases.filter((item) => compareVersions(item.version, wanted) <= 0).at(-1) ?? (releases[0] as SingboxRelease);
  return {
    release,
    issue: makeIssue({
      code: "SBK_VERSION_UNKNOWN",
      severity: "warning",
      category: "compatibility",
      path: "/",
      message: `The kit has no data for sing-box ${wanted}. It checks against ${release.version}.`,
      suggestion: "Add the release to singbox-parity.config.ts and run bun run generate."
    })
  };
}

/** The JSON Schema of a release, for editors such as Monaco. It has no node-pro additions. */
export function getSingboxJsonSchema(options: VersionOptions = {}): SchemaNode {
  return singboxSchemas[resolveSingboxRelease(options).release.schema] as SchemaNode;
}
