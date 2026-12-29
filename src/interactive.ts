import { existsSync } from "node:fs";
import { copyFile, lstat, mkdir, readFile, realpath, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { findProgram, howTo } from "./programs.ts";
import { isInside } from "./safe.ts";

/**
 * Whether repoguard checks by itself. The choice is kept outside every project, so a project from a stranger cannot switch it off.
 */
interface Choice { on: boolean; /** Also check the code Claude just wrote. */ code: boolean; /** Projects that differ from the rest. */ projects: Record<string, boolean> }
const file = () => join(process.env.REPOGUARD_CONFIG_DIR ?? join(homedir(), ".config", "repoguard"), "interactive.json");
const claudeFile = () => join(process.env.CLAUDE_CONFIG_DIR ?? join(homedir(), ".claude"), "settings.json");

async function load(): Promise<Choice> {
  let text: string;
  try { text = await readFile(file(), "utf8"); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return { on: false, code: true, projects: {} }; throw e; }
  const c = JSON.parse(text);
  if (typeof c?.on !== "boolean" || typeof (c.projects ?? {}) !== "object") throw new Error(`${file()} is not valid`);
  return { on: c.on, code: c.code !== false, projects: c.projects ?? {} };
}
async function put(path: string, value: unknown) {
  // Follow a link, such as one to a folder with settings under version control, instead of replacing it.
  const target = await realpath(path).catch(() => path), fresh = `${target}.${process.pid}.new`;
  await mkdir(dirname(target), { recursive: true });
  await writeFile(fresh, `${JSON.stringify(value, null, 2)}\n`, { mode: (await lstat(target).catch(() => undefined))?.mode ?? 0o600 });
  await rename(fresh, target);
}
/** The project folder closest to this one decides. */
const decide = (c: Choice, dir: string) => { const own = Object.keys(c.projects).filter((p) => isInside(p, dir)).sort((a, b) => b.length - a.length)[0]; return own === undefined ? c.on : c.projects[own]!; };
export const isOn = async (dir: string) => decide(await load(), await realpath(dir).catch(() => resolve(dir)));

export const checksCode = async (dir: string) => (await load()).code && (await isOn(dir));

const self = () => fileURLToPath(import.meta.url);
/** Recognizes its own entry, wherever the server was installed at the time. */
const ours = (h: any) => Array.isArray(h?.args) && h.args.length === 2 && ["hook", "after-work", "last-result"].includes(h.args[1]) && /(repoguard.*[\\/]|^)server\.(mjs|ts)$/.test(String(h.args[0]));
/** Homebrew's real path contains the version and disappears on upgrade; its bin link does not. */
const node = () => { const link = process.execPath.replace(/\/Cellar\/node[^/]*\/.*$/, "/bin/node"); return existsSync(link) ? link : process.execPath; };

/** Before a command, in the background after an answer, and at the next message. */
const ENTRIES = (program: string, code: boolean): Record<string, object> => {
  const start = (word: string, timeout: number, more = {}) => ({ hooks: [{ type: "command", command: node(), args: [program, word], timeout, ...more }] });
  return { PreToolUse: { matcher: "Bash|PowerShell", ...start("hook", 30) }, ...(code ? { Stop: start("after-work", 280, { asyncRewake: true }), UserPromptSubmit: start("last-result", 10) } : {}) };
};
/** Adds or removes repoguard's own entries in Claude Code's settings. Everything else stays as it is. */
async function connect(on: boolean, code: boolean, program: string): Promise<string | undefined> {
  const path = claudeFile();
  let text: string | undefined;
  try { text = await readFile(path, "utf8"); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
  if (text === undefined && !on) return undefined;
  let doc: any;
  try { doc = text?.trim() ? JSON.parse(text) : {}; } catch { throw new Error(`${path} is not valid JSON, so nothing was changed`); }
  const old = doc?.hooks ?? {}, entries = on ? ENTRIES(program, code) : {}, hooks: Record<string, any[]> = {};
  if (doc === null || typeof doc !== "object" || Array.isArray(doc) || typeof old !== "object" || Array.isArray(old) || Object.values(old).some((l) => !Array.isArray(l))) throw new Error(`${path} has an unexpected layout, so nothing was changed`);
  for (const event of new Set([...Object.keys(old), ...Object.keys(entries)])) {
    const list: any[] = old[event] ?? [], kept = list.flatMap((g: any) => { if (!Array.isArray(g?.hooks) || !g.hooks.some(ours)) return [g]; const hooks = g.hooks.filter((h: any) => !ours(h)); return hooks.length ? [{ ...g, hooks }] : []; });
    if (entries[event]) kept.push(entries[event]);
    // An empty list of the user's own stays; one that only held repoguard goes.
    if (kept.length || (event in old && !list.length)) hooks[event] = kept;
  }
  if (JSON.stringify(hooks) === JSON.stringify(old)) return path;
  const { hooks: _h, ...rest } = doc;
  if (text !== undefined) await copyFile(path, `${path}.before-repoguard`);
  await put(path, Object.keys(hooks).length ? { ...rest, hooks } : rest);
  return path;
}

export async function interactive(a: { setting: "on" | "off" | "status"; project?: string; code?: boolean }, program = self()): Promise<string> {
  const c = await load(), dir = a.project === undefined ? undefined : await realpath(resolve(a.project));
  if (a.setting !== "status") {
    const on = a.setting === "on";
    if (a.code !== undefined) c.code = a.code;
    if (dir === undefined) { c.on = on; if (!on) c.projects = {}; } else if (on === decide({ ...c, projects: Object.fromEntries(Object.entries(c.projects).filter(([p]) => p !== dir)) }, dir)) delete c.projects[dir]; else c.projects[dir] = on;
    // First the settings that can fail, so the answer below is never ahead of what really happened.
    await connect(c.on || Object.values(c.projects).some(Boolean), c.code, program);
    await put(file(), c);
  }
  const except = Object.entries(c.projects).filter(([, v]) => v !== c.on).map(([p]) => p), on = dir === undefined ? c.on : decide(c, dir);
  return [
    `INTERACTIVE ${on ? "ON" : "OFF"}${dir === undefined ? "" : ` for ${dir}`}`,
    on ? "Before Claude installs a package or makes a commit, repoguard checks it by itself. It shows one line when all is well, and asks when something is wrong." : "repoguard only checks when you ask for it.",
    ...(on ? [c.code ? `When Claude finishes an answer, repoguard also checks the code that just changed, in the background. It shows one line at your next message, and lets Claude look at anything that is wrong.${findProgram("semgrep") || process.env.REPOGUARD_SEMGREP ? "" : ` This part needs Semgrep, which is not installed. To install it: ${howTo("install", "semgrep")}`}` : "The check of code that Claude just wrote is off."] : []),
    ...(dir === undefined && except.length ? [`${c.on ? "Off" : "On"} only for:`, ...except.map((p) => `  - ${p}`)] : []),
    ...(a.setting === "status" ? [] : [`Set in ${claudeFile()}. If a chat that is already open does not follow, open a new one.`]),
  ].join("\n");
}
