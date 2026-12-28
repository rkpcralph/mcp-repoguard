import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { promisify } from "node:util";
import { compareVersions } from "./versions.ts";

const run = promisify(execFile);
/** 0.69.4 was a compromised release, and later versions fixed path traversal flaws. */
const MINIMUM = "0.72.0";

/** Editors often start servers without the shell's PATH, so look in the usual places too. Relative PATH entries are ignored. */
export const findProgram = (name: string) =>
  [...(process.env.PATH ?? "").split(delimiter), "/opt/homebrew/bin", "/usr/local/bin", join(process.env.HOME ?? "/", ".docker", "bin")].filter((d) => d.startsWith("/")).map((d) => join(d, name)).find((p) => existsSync(p));

/** Runs Trivy and returns its JSON report, or a string that says why it cannot run. */
export async function trivy(args: string[], timeout: number, extraEnv: Record<string, string> = {}): Promise<any | string> {
  const program = process.env.REPOGUARD_TRIVY ?? findProgram("trivy");
  if (!program) return "Trivy is not installed. Install it with: brew install trivy";
  // Run from an empty folder: a scanned project could otherwise switch checks off with its own trivy.yaml or .trivyignore.
  const cwd = await mkdtemp(join(tmpdir(), "repoguard-trivy-"));
  try {
    const opts = { cwd, maxBuffer: 512 * 1024 * 1024, env: { ...process.env, ...extraEnv, TRIVY_DISABLE_TELEMETRY: "true", TRIVY_SKIP_VERSION_CHECK: "true" } };
    const version = String(JSON.parse((await run(program, ["version", "--format", "json"], { ...opts, timeout: 20_000 })).stdout).Version);
    if (compareVersions(version, MINIMUM) < 0) return `Trivy ${version} is too old; ${MINIMUM} or newer is needed because of known security problems. Update it with: brew upgrade trivy`;
    let stdout: string, stderr = "";
    try {
      // Without --quiet Trivy names the files it could not read; its report calls those files fine.
      ({ stdout, stderr } = await run(program, [args[0]!, "--format", "json", ...(args[0] === "config" ? [] : ["--quiet"]), "--exit-code", "0", ...args.slice(1)], { ...opts, timeout }));
    } catch (e) {
      const err = e as Error & { stderr?: string; killed?: boolean };
      throw new Error(err.killed ? `Trivy did not finish within ${timeout / 1000} seconds` : `Trivy failed: ${(err.stderr || err.message).trim().split("\n").at(-1)!.slice(0, 300)}`);
    }
    const report = JSON.parse(stdout);
    if (typeof report?.SchemaVersion !== "number") throw new Error("Trivy gave an unexpected answer");
    report.unreadable = [...new Set([...stderr.matchAll(/^\S+\s+ERROR\s[^\n]*?\bfile_path="([^"\n]{1,500})"/gm)].map((m) => m[1]!))];
    return report;
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}
