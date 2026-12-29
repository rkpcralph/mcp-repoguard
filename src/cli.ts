import { writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { badge } from "./badge.ts";
import { PRIORITIES, type Priority } from "./intel.ts";
import { interactive } from "./interactive.ts";
import { withSharedListings } from "./lockfiles.ts";
import { listener } from "./progress.ts";
import { plain } from "./safe.ts";
import { sarif } from "./sarif.ts";
import { type Everything, PARTS, type Part, everything } from "./tools.ts";
import { VERSION } from "./version.ts";

const HELP = `repoguard ${VERSION}

  repoguard check [folder]     run the checks and exit with a code a script can use
  repoguard interactive on     let Claude Code check packages and commits by itself; also off and status
  repoguard interactive off .  the same, only for this folder
                               (on --without-code leaves out the check of code Claude just wrote)
  repoguard                    without arguments: start the MCP server

  --changed                    only secrets and own code, in files changed since the last commit
  --base <branch>              the same, for everything since this branch split off
  --only <a,b>                 only these checks: ${PARTS.join(", ")}
  --image <name>               also scan this local Docker image
  --no-history                 do not search git history for secrets
  --fail-on <level>            lowest urgency that fails: ${PRIORITIES.join(", ")} (default soon), or never
  --strict                     also fail when something could not be checked
  --format <text|json|sarif>   default text
  --sarif-file <file>          also write the findings to this file as sarif

Exit codes: 0 nothing at that level, 1 findings, 2 a check could not run or the command is wrong.`;

const list = (e: Everything) => ({
  version: VERSION, folder: e.root, status: e.status,
  checks: e.results.map((r) => ({ name: r.name, status: r.o.text.split("\n", 1)[0], failed: r.failed, notChecked: r.o.gaps })),
  findings: e.results.flatMap((r) => (r.o.places ?? []).map((p) => ({ check: r.name, ...p }))), accepted: e.results.flatMap((r) => r.o.accepted),
});

/** Runs from a terminal, a git hook or a build server. Returns the text and the exit code. */
export async function cli(args: string[]): Promise<{ out: string; code: number; error?: boolean }> {
  try {
    const { values: v, positionals } = parseArgs({ args, allowPositionals: true, options: {
      changed: { type: "boolean" }, base: { type: "string" }, only: { type: "string" }, image: { type: "string" }, "no-history": { type: "boolean" },
      "fail-on": { type: "string", default: "soon" }, strict: { type: "boolean" }, format: { type: "string", default: "text" }, "sarif-file": { type: "string" }, "without-code": { type: "boolean" }, help: { type: "boolean", short: "h" }, version: { type: "boolean", short: "v" },
    } });
    if (v.version) return { out: VERSION, code: 0 };
    if (positionals[0] === "interactive" && !v.help) {
      const setting = positionals[1] ?? "status";
      if (!["on", "off", "status"].includes(setting) || positionals.length > 3) throw new Error("use: repoguard interactive on|off|status [folder]");
      return { out: badge(await interactive({ setting: setting as "on", ...(v["without-code"] ? { code: false } : setting === "on" && !positionals[2] ? { code: true } : {}), ...(positionals[2] ? { project: positionals[2] } : {}) })), code: 0 };
    }
    if (v.help) return { out: HELP, code: 0 };
    if (positionals[0] !== "check" || positionals.length > 2) throw new Error("use: repoguard check [folder], or --help");
    const only = v.only?.split(",").map((s) => s.trim()).filter(Boolean) as Part[] | undefined, level = v["fail-on"]!;
    const odd = only?.find((p) => !PARTS.includes(p));
    if (odd !== undefined || only?.length === 0) throw new Error(`--only takes ${PARTS.join(", ")}`);
    if (level !== "never" && !PRIORITIES.includes(level as Priority)) throw new Error(`--fail-on takes ${PRIORITIES.join(", ")} or never`);
    if (!["text", "json", "sarif"].includes(v.format!)) throw new Error("--format takes text, json or sarif");
    const changed = !!v.changed || v.base !== undefined;
    if (changed && (v.image || only?.some((p) => p !== "secrets" && p !== "code"))) throw new Error("only secrets and code can be limited to changed files");
    if (only?.includes("image") && !v.image) throw new Error("name the image with --image");
    const say = process.stderr.isTTY ? (m: string) => { process.stderr.write(`${plain(m)}\n`); } : () => {};
    const e = await listener.run(say, () => withSharedListings(() => everything({
      ...(positionals[1] ? { path: positionals[1] } : {}), ...(v.image ? { image: v.image } : {}), ...(v["no-history"] ? { history: false } : {}), ...(changed ? { changed } : {}), ...(v.base !== undefined ? { base: v.base } : {}),
      ...(only ? { only: v.image && !only.includes("image") ? [...only, "image"] : only } : {}),
    }, false, false)));
    if (v["sarif-file"]) await writeFile(v["sarif-file"], sarif(e));
    const found = level !== "never" && e.todos.some((t) => PRIORITIES.indexOf(t.priority) <= PRIORITIES.indexOf(level as Priority));
    const blind = e.results.some((r) => r.failed || /^NOT CHECKED/.test(r.o.text)) || (v.strict && e.open.length > 0);
    return { out: v.format === "sarif" ? sarif(e) : v.format === "json" ? JSON.stringify(list(e), null, 2) : badge(e.overview), code: found ? 1 : blind ? 2 : 0 };
  } catch (e) {
    return { out: `repoguard: ${plain((e as Error).message, 1000)}`, code: 2, error: true };
  }
}
