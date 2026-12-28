import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** A stand-in for a scanner, written in JavaScript so it runs on every system. */
export async function fake(script: string, dir?: string): Promise<string> {
  const path = join(dir ?? (await mkdtemp(join(tmpdir(), "rg-tool-"))), "tool.cjs");
  await writeFile(path, script);
  return path;
}
/** Answers "version" with a version and everything else with this report. */
export const fakeTrivy = (report: unknown, version = "0.77.0") => fake(`console.log(process.argv[2] === "version" ? ${JSON.stringify(JSON.stringify({ Version: version }))} : ${JSON.stringify(JSON.stringify(report))});`);
