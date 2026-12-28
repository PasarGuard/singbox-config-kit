import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Path of the sing-box program, from SINGBOX_BINARY. Tests that need it are skipped without it. */
export const singboxBinary = process.env.SINGBOX_BINARY && existsSync(process.env.SINGBOX_BINARY) ? process.env.SINGBOX_BINARY : undefined;

export const workDirectory = mkdtempSync(join(tmpdir(), "singbox-kit-"));
process.on("exit", () => rmSync(workDirectory, { recursive: true, force: true }));

let counter = 0;

export function writeConfig(config: unknown): string {
  counter += 1;
  const path = join(workDirectory, `config-${counter}.json`);
  writeFileSync(path, typeof config === "string" ? config : JSON.stringify(config));
  return path;
}

function plain(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/\u001b\[[0-9;]*m/g, "").trim();
}

/** The complaint of `sing-box check`, or undefined when it accepts the config. */
export function check(config: unknown): Promise<string | undefined> {
  return run(["check", "-D", workDirectory, "-c", writeConfig(config)], 20_000).then(({ code, output }) => (code === 0 ? undefined : output || `exit code ${code}`));
}

/** The complaint of `sing-box run`, or undefined when it is still running after a moment. */
export async function start(config: unknown, milliseconds = 700): Promise<string | undefined> {
  const { code, output } = await run(["run", "-D", workDirectory, "-c", writeConfig(config)], milliseconds);
  // On a busy machine it may not have come to the config yet. `check` always answers.
  return code === undefined ? check(config) : output || `exit code ${code}`;
}

function run(args: readonly string[], milliseconds: number): Promise<{ readonly code: number | undefined; readonly output: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(singboxBinary as string, args, { stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    let stopped = false;
    const timer = setTimeout(() => {
      stopped = true;
      child.kill("SIGKILL");
    }, milliseconds);
    for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk: Buffer) => (output += chunk.toString()));
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      const lines = plain(output).split("\n");
      const line = lines.find((item) => /FATAL|panic/.test(item)) ?? lines.at(-1) ?? "";
      resolve({ code: stopped ? undefined : (code ?? -1), output: line.replace(/^FATAL\[\d+\]\s*/, "") });
    });
  });
}

/** Runs a few at a time and keeps the order. */
export async function mapPool<T, R>(items: readonly T[], size: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = [];
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(size, items.length) }, async () => {
      while (next < items.length) {
        const index = next++;
        results[index] = await work(items[index] as T);
      }
    })
  );
  return results;
}
