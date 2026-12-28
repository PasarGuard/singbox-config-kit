import { spawn } from "node:child_process";
import { constants } from "node:fs";
import { access, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import type { SingboxConfig } from "../core/generated-types.js";
import type { JsonObject } from "../core/types.js";

export type SingboxCheckOptions = {
  /** The sing-box program. By default SINGBOX_BINARY, or the one in PATH. */
  readonly binaryPath?: string;
  readonly timeoutMs?: number;
  /** Relative paths in the config start here. By default an empty folder. */
  readonly workingDirectory?: string;
};

export type SingboxCheckResult = {
  readonly ok: boolean;
  readonly binaryPath: string;
  readonly exitCode: number | null;
  /** What sing-box wrote, without colors. */
  readonly output: string;
};

function run(command: string, args: readonly string[], timeoutMs: number): Promise<{ readonly exitCode: number | null; readonly output: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`sing-box did not answer within ${timeoutMs} ms.`));
    }, timeoutMs);
    for (const stream of [child.stdout, child.stderr]) {
      stream.setEncoding("utf8");
      stream.on("data", (chunk: string) => (output += chunk));
    }
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("close", (exitCode) => {
      clearTimeout(timer);
      // eslint-disable-next-line no-control-regex
      resolve({ exitCode, output: output.replace(/\u001b\[[0-9;]*m/g, "").trim() });
    });
  });
}

function isExecutable(path: string): Promise<boolean> {
  return access(path, constants.X_OK).then(
    () => true,
    () => false
  );
}

/** The sing-box program from SINGBOX_BINARY or PATH. */
export async function findSingboxBinary(candidates: readonly string[] = []): Promise<string | undefined> {
  const name = process.platform === "win32" ? "sing-box.exe" : "sing-box";
  const inPath = (process.env.PATH ?? "").split(delimiter).filter(Boolean).map((folder) => join(folder, name));
  for (const path of [...candidates, ...(process.env.SINGBOX_BINARY ? [process.env.SINGBOX_BINARY] : []), ...inPath]) if (await isExecutable(path)) return path;
  return undefined;
}

async function requireBinary(path: string | undefined): Promise<string> {
  const binary = path ?? (await findSingboxBinary());
  if (!binary) throw new Error("There is no sing-box program. Pass binaryPath or set SINGBOX_BINARY.");
  return binary;
}

/** The version of the program, such as 1.14.11. */
export async function getSingboxVersion(binaryPath?: string): Promise<string | undefined> {
  const { output } = await run(await requireBinary(binaryPath), ["version"], 10_000);
  return /sing-box version (\S+)/.exec(output)?.[1];
}

/**
 * Asks the real program with `sing-box check`. It misses some problems that only show at the start, such as ports two
 * inbounds share, which validateSingboxConfig finds. node-pro's `flow` on inbounds is an error for the program.
 */
export async function checkSingboxConfig(config: SingboxConfig | JsonObject, options: SingboxCheckOptions = {}): Promise<SingboxCheckResult> {
  const binaryPath = await requireBinary(options.binaryPath);
  const folder = await mkdtemp(join(tmpdir(), "singbox-config-kit-"));
  const path = join(folder, "config.json");
  try {
    // Configs hold keys and passwords.
    await writeFile(path, JSON.stringify(config), { encoding: "utf8", mode: 0o600 });
    const { exitCode, output } = await run(binaryPath, ["check", "-D", options.workingDirectory ?? folder, "-c", path], options.timeoutMs ?? 30_000);
    return { ok: exitCode === 0, binaryPath, exitCode, output };
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}
