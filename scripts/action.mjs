// Runs the command line version for the GitHub action, with the settings from action.yml, and puts the result on the summary page of the job.
import { spawnSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function argumentsFor(env) {
  const on = (name) => {
    const v = (env[name] ?? "").trim().toLowerCase();
    if (!["", "true", "false"].includes(v)) throw new Error(`${name.slice(3).toLowerCase().replaceAll("_", "-")} takes true or false`);
    return v === "true";
  };
  const args = ["check"], base = env.GITHUB_BASE_REF;
  // One text per setting, with "=", so a value that starts with a dash stays a value.
  if (on("RG_CHANGES_ONLY") && base) args.push(`--base=origin/${base}`);
  else if (!on("RG_HISTORY")) args.push("--no-history");
  if (env.RG_ONLY) args.push(`--only=${env.RG_ONLY}`);
  args.push(`--fail-on=${env.RG_FAIL_ON || "soon"}`);
  if (on("RG_STRICT")) args.push("--strict");
  if (env.RG_SARIF_FILE) args.push(`--sarif-file=${env.RG_SARIF_FILE}`);
  return [...args, "--", env.RG_PATH || "."];
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  let args;
  try { args = argumentsFor(process.env); } catch (e) { console.log(`::error::repoguard: ${e.message}`); process.exit(2); }
  const server = fileURLToPath(new URL("../dist/server.mjs", import.meta.url));
  const run = spawnSync(process.execPath, [server, ...args], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "inherit"] });
  const out = run.stdout ?? "";
  // Lines that start with :: are orders to GitHub, and the text can hold names from the project.
  console.log(out.replace(/^(\s*)::/gm, "$1: :"));
  // GitHub refuses a summary of more than 1 MB.
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, out.length > 900_000 ? `${out.slice(0, 900_000)}\n\nThe rest is in the log of this job.\n` : out);
  process.exit(run.status ?? 2);
}
