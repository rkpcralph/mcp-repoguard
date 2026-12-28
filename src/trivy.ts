import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findProgram, howTo, start } from "./programs.ts";
import { compareVersions } from "./versions.ts";

/** 0.69.4 was a compromised release, and later versions fixed path traversal flaws. */
const MINIMUM = "0.72.0";

/** Runs Trivy and returns its JSON report, or a string that says why it cannot run. */
export async function trivy(args: string[], timeout: number, extraEnv: Record<string, string> = {}): Promise<any | string> {
  const program = process.env.REPOGUARD_TRIVY ?? findProgram("trivy");
  if (!program) return `Trivy is not installed. To install it: ${howTo("install", "trivy")}`;
  // Run from an empty folder: a scanned project could otherwise switch checks off with its own trivy.yaml or .trivyignore.
  const cwd = await mkdtemp(join(tmpdir(), "repoguard-trivy-"));
  try {
    const opts = { cwd, maxBuffer: 512 * 1024 * 1024, env: { ...process.env, ...extraEnv, TRIVY_DISABLE_TELEMETRY: "true", TRIVY_SKIP_VERSION_CHECK: "true" } };
    const version = String(JSON.parse((await start(program, ["version", "--format", "json"], { ...opts, timeout: 20_000 })).stdout).Version);
    if (compareVersions(version, MINIMUM) < 0) return `Trivy ${version} is too old; ${MINIMUM} or newer is needed because of known security problems. To update it: ${howTo("upgrade", "trivy", program)}`;
    let stdout: string, stderr = "";
    try {
      // Without --quiet Trivy names the files it could not read; its report calls those files fine.
      ({ stdout, stderr } = await start(program, [args[0]!, "--format", "json", ...(args[0] === "config" ? [] : ["--quiet"]), "--exit-code", "0", ...args.slice(1)], { ...opts, timeout }));
    } catch (e) {
      const err = e as Error & { stderr?: string; killed?: boolean };
      throw new Error(err.killed ? `Trivy did not finish within ${timeout / 1000} seconds` : `Trivy failed: ${(err.stderr || err.message).trim().split("\n").at(-1)!.slice(0, 300)}`);
    }
    const report = JSON.parse(stdout);
    if (typeof report?.SchemaVersion !== "number") throw new Error("Trivy gave an unexpected answer");
    report.unreadable = [...new Set([...stderr.matchAll(/^\S+\s+ERROR\s[^\n]*?\bfile_path="([^"\n]{1,500})"/gm)].map((m) => m[1]!.replace(/\\+/g, "/")))];
    return report;
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}
