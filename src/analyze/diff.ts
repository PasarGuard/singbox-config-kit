import type { SingboxConfig } from "../core/generated-types.js";
import { isJsonObject, joinPointer, sameJson } from "../core/json.js";
import type { DiffEntry, JsonValue } from "../core/types.js";

type List = readonly JsonValue[];

/** Above this many comparisons a list is compared by position only. */
const MAX_COMPARISONS = 1_000_000;

/** Tags of a list whose entries all have one of their own. */
function tagsOf(list: List): string[] | undefined {
  const tags = list.map((item) => (isJsonObject(item) && typeof item.tag === "string" && item.tag !== "" ? item.tag : undefined));
  return tags.every((tag) => tag !== undefined) && new Set(tags).size === tags.length ? (tags as string[]) : undefined;
}

function diffValue(before: JsonValue | undefined, after: JsonValue | undefined, path: string, beforePath: string, output: DiffEntry[]): void {
  if (sameJson(before, after)) return;
  if (before === undefined) output.push({ op: "added", path: path || "/", after: after as JsonValue });
  else if (after === undefined) output.push({ op: "removed", path: beforePath || "/", before });
  else if (Array.isArray(before) && Array.isArray(after)) diffList(before as List, after as List, path, beforePath, output);
  else if (isJsonObject(before) && isJsonObject(after)) {
    for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) diffValue(before[key], after[key], joinPointer(path, key), joinPointer(beforePath, key), output);
  } else output.push({ op: "changed", path: path || "/", before, after });
}

function diffList(before: List, after: List, path: string, beforePath: string, output: DiffEntry[]): void {
  const [oldTags, newTags] = [tagsOf(before), tagsOf(after)];
  if (oldTags && newTags) {
    for (const [index, tag] of oldTags.entries()) if (!newTags.includes(tag)) output.push({ op: "removed", path: joinPointer(beforePath, index), before: before[index] as JsonValue });
    for (const [index, tag] of newTags.entries()) {
      const old = oldTags.indexOf(tag);
      diffValue(old < 0 ? undefined : before[old], after[index], joinPointer(path, index), joinPointer(beforePath, old), output);
    }
    const kept = oldTags.filter((tag) => newTags.includes(tag));
    const now = newTags.filter((tag) => oldTags.includes(tag));
    if (kept.some((tag, index) => tag !== now[index])) output.push({ op: "moved", path, before: oldTags, after: newTags });
    return;
  }

  const kept = commonEntries(before, after);
  let [left, right] = [0, 0];
  for (const [nextLeft, nextRight] of [...kept, [before.length, after.length] as const]) {
    // What stands between two equal entries was changed in place, as far as both sides have something there.
    for (; left < nextLeft && right < nextRight; left += 1, right += 1) diffValue(before[left], after[right], joinPointer(path, right), joinPointer(beforePath, left), output);
    for (; left < nextLeft; left += 1) output.push({ op: "removed", path: joinPointer(beforePath, left), before: before[left] as JsonValue });
    for (; right < nextRight; right += 1) output.push({ op: "added", path: joinPointer(path, right), after: after[right] as JsonValue });
    [left, right] = [nextLeft + 1, nextRight + 1];
  }
}

/** Index pairs of the longest run of entries that both lists have in the same order. */
function commonEntries(before: List, after: List): (readonly [number, number])[] {
  const pairs: (readonly [number, number])[] = [];
  let start = 0;
  while (start < before.length && start < after.length && sameJson(before[start], after[start])) {
    pairs.push([start, start]);
    start += 1;
  }
  let [endLeft, endRight] = [before.length, after.length];
  const tail: (readonly [number, number])[] = [];
  while (endLeft > start && endRight > start && sameJson(before[endLeft - 1], after[endRight - 1])) {
    endLeft -= 1;
    endRight -= 1;
    tail.unshift([endLeft, endRight]);
  }
  const [rows, columns] = [endLeft - start, endRight - start];
  if (rows * columns > 0 && rows * columns <= MAX_COMPARISONS) {
    const lengths = Array.from({ length: rows + 1 }, () => new Uint32Array(columns + 1));
    const at = (row: number, column: number): number => lengths[row]?.[column] ?? 0;
    for (let row = rows - 1; row >= 0; row -= 1) {
      for (let column = columns - 1; column >= 0; column -= 1) {
        const same = sameJson(before[start + row], after[start + column]);
        (lengths[row] as Uint32Array)[column] = same ? at(row + 1, column + 1) + 1 : Math.max(at(row + 1, column), at(row, column + 1));
      }
    }
    for (let [row, column] = [0, 0]; row < rows && column < columns; ) {
      if (sameJson(before[start + row], after[start + column])) pairs.push([start + row++, start + column++]);
      else if (at(row + 1, column) >= at(row, column + 1)) row += 1;
      else column += 1;
    }
  }
  return [...pairs, ...tail];
}

/** What differs between two configs. Entries with a tag are matched by it, so a new inbound at the top is one change. */
export function diffConfigs(before: SingboxConfig | JsonValue, after: SingboxConfig | JsonValue): DiffEntry[] {
  const output: DiffEntry[] = [];
  diffValue(before as JsonValue, after as JsonValue, "", "", output);
  return output;
}
