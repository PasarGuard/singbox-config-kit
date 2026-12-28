import type { JsonValue } from "./types.js";

export type JsoncError = { readonly message: string; readonly line: number; readonly column: number };

export type JsoncResult = {
  readonly value?: JsonValue;
  readonly error?: JsoncError;
  /** Pointers of keys that stand twice in one object. As in sing-box, the last one wins. */
  readonly duplicates: readonly string[];
};

/** No config is this deep. Without a limit such a text would crash the page. */
const MAX_DEPTH = 200;

class SyntaxProblem extends Error {
  constructor(message: string, readonly offset: number) {
    super(message);
  }
}

/** Reads JSON the way sing-box does: with comments (`//`, `#` and block comments) and commas at the end of lists. */
export function parseJsonc(text: string): JsoncResult {
  const duplicates: string[] = [];
  let depth = 0;
  let at = text.charCodeAt(0) === 0xfeff ? 1 : 0;

  const fail = (message: string, offset = at): never => {
    throw new SyntaxProblem(message, offset);
  };

  function skip(): void {
    for (;;) {
      while (at < text.length && /\s/.test(text[at] as string)) at += 1;
      if (text[at] === "#" || text.startsWith("//", at)) {
        const end = text.indexOf("\n", at);
        at = end < 0 ? text.length : end;
      } else if (text.startsWith("/*", at)) {
        const end = text.indexOf("*/", at + 2);
        if (end < 0) fail("The comment has no end");
        at = end + 2;
      } else return;
    }
  }

  function string(): string {
    const start = at;
    at += 1;
    while (at < text.length && text[at] !== '"') {
      if (text[at] === "\n") fail("The text has no closing quote", start);
      at += text[at] === "\\" ? 2 : 1;
    }
    if (at >= text.length) fail("The text has no closing quote", start);
    at += 1;
    try {
      return JSON.parse(text.slice(start, at)) as string;
    } catch {
      return fail("The text has a wrong escape", start);
    }
  }

  function value(path: string): JsonValue {
    skip();
    const char = text[at];
    if (char === undefined) return fail("The JSON ends too early");
    if (char === '"') return string();
    if (char === "{" || char === "[") {
      depth += 1;
      if (depth > MAX_DEPTH) fail("The JSON has too many levels");
      const result = char === "{" ? object(path) : list(path);
      depth -= 1;
      return result;
    }
    const word = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![\w.+-])/.exec(text.slice(at, at + 400))?.[0];
    if (word === undefined) return fail(`Unexpected ${JSON.stringify(char)}`);
    at += word.length;
    return JSON.parse(word) as JsonValue;
  }

  function object(path: string): JsonValue {
    const result: Record<string, JsonValue> = {};
    at += 1;
    for (;;) {
      skip();
      if (text[at] === "}") break;
      if (text[at] !== '"') fail(text[at] === undefined ? "The object has no closing brace" : "A name in quotes should stand here");
      const name = string();
      const child = `${path}/${name.replace(/~/g, "~0").replace(/\//g, "~1")}`;
      skip();
      if (text[at] !== ":") fail("A colon is missing after the name");
      at += 1;
      if (Object.hasOwn(result, name)) duplicates.push(child);
      // Object.defineProperty keeps a key named __proto__ as plain data.
      Object.defineProperty(result, name, { value: value(child), enumerable: true, configurable: true, writable: true });
      skip();
      if (text[at] === ",") at += 1;
      else if (text[at] !== "}") fail(text[at] === undefined ? "The object has no closing brace" : "A comma is missing");
    }
    at += 1;
    return result;
  }

  function list(path: string): JsonValue {
    const result: JsonValue[] = [];
    at += 1;
    for (;;) {
      skip();
      if (text[at] === "]") break;
      result.push(value(`${path}/${result.length}`));
      skip();
      if (text[at] === ",") at += 1;
      else if (text[at] !== "]") fail(text[at] === undefined ? "The list has no closing bracket" : "A comma is missing");
    }
    at += 1;
    return result;
  }

  try {
    const result = value("");
    skip();
    if (at < text.length) fail("There is more text after the JSON");
    return { value: result, duplicates };
  } catch (problem) {
    if (!(problem instanceof SyntaxProblem)) throw problem;
    const before = text.slice(0, problem.offset).split("\n");
    return { error: { message: problem.message, line: before.length, column: (before.at(-1)?.length ?? 0) + 1 }, duplicates };
  }
}
