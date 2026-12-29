import { existsSync } from "node:fs";
import { copyFile, lstat, mkdir, readFile, realpath, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isInside } from "./safe.ts";

/**
 * Whether repoguard checks by itself. The choice is kept outside every project, so a project from a stranger cannot switch it off.
 */
interface Choice { on: boolean; /** Projects that differ from the rest. */ projects: Record<string, boolean> }
const file = () => join(process.env.REPOGUARD_CONFIG_DIR ?? join(homedir(), ".config", "repoguard"), "interactive.json");
const claudeFile = () => join(process.env.CLAUDE_CONFIG_DIR ?? join(homedir(), ".claude"), "settings.json");

async function load(): Promise<Choice> {
  let text: string;
  try { text = await readFile(file(), "utf8"); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return { on: false, projects: {} }; throw e; }
  const c = JSON.parse(text);
  if (typeof c?.on !== "boolean" || typeof (c.projects ?? {}) !== "object") throw new Error(`${file()} is not valid`);
  return { on: c.on, projects: c.projects ?? {} };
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

const self = () => fileURLToPath(import.meta.url);
/** Recognizes its own entry, wherever the server was installed at the time. */
const ours = (h: any) => Array.isArray(h?.args) && h.args.length === 2 && h.args[1] === "hook" && /(repoguard.*[\\/]|^)server\.(mjs|ts)$/.test(String(h.args[0]));
/** Homebrew's real path contains the version and disappears on upgrade; its bin link does not. */
const node = () => { const link = process.execPath.replace(/\/Cellar\/node[^/]*\/.*$/, "/bin/node"); return existsSync(link) ? link : process.execPath; };

/** Adds or removes the one entry in Claude Code's settings that starts repoguard before a command. Everything else stays as it is. */
async function connect(on: boolean, program: string): Promise<string | undefined> {
  const path = claudeFile();
  let text: string | undefined;
  try { text = await readFile(path, "utf8"); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
  if (text === undefined && !on) return undefined;
  let doc: any;
  try { doc = text?.trim() ? JSON.parse(text) : {}; } catch { throw new Error(`${path} is not valid JSON, so nothing was changed`); }
  const list = doc?.hooks?.PreToolUse ?? [];
  if (doc === null || typeof doc !== "object" || Array.isArray(doc) || !Array.isArray(list)) throw new Error(`${path} has an unexpected layout, so nothing was changed`);
  const kept = list.flatMap((g: any) => { if (!Array.isArray(g?.hooks) || !g.hooks.some(ours)) return [g]; const hooks = g.hooks.filter((h: any) => !ours(h)); return hooks.length ? [{ ...g, hooks }] : []; });
  if (on) kept.push({ matcher: "Bash|PowerShell", hooks: [{ type: "command", command: node(), args: [program, "hook"], timeout: 30 }] });
  if (JSON.stringify(kept) === JSON.stringify(list)) return path;
  const { PreToolUse: _, ...others } = doc.hooks ?? {}, hooks = kept.length ? { ...others, PreToolUse: kept } : others, { hooks: _h, ...rest } = doc;
  if (text !== undefined) await copyFile(path, `${path}.before-repoguard`);
  await put(path, Object.keys(hooks).length ? { ...rest, hooks } : rest);
  return path;
}

export async function interactive(a: { setting: "on" | "off" | "status"; project?: string }, program = self()): Promise<string> {
  const c = await load(), dir = a.project === undefined ? undefined : await realpath(resolve(a.project));
  if (a.setting !== "status") {
    const on = a.setting === "on";
    if (dir === undefined) { c.on = on; if (!on) c.projects = {}; } else if (on === decide({ ...c, projects: Object.fromEntries(Object.entries(c.projects).filter(([p]) => p !== dir)) }, dir)) delete c.projects[dir]; else c.projects[dir] = on;
    // First the settings that can fail, so the answer below is never ahead of what really happened.
    await connect(c.on || Object.values(c.projects).some(Boolean), program);
    await put(file(), c);
  }
  const except = Object.entries(c.projects).filter(([, v]) => v !== c.on).map(([p]) => p), on = dir === undefined ? c.on : decide(c, dir);
  return [
    `INTERACTIVE ${on ? "ON" : "OFF"}${dir === undefined ? "" : ` for ${dir}`}`,
    on ? "Before Claude installs a package or makes a commit, repoguard checks it by itself. It shows one line when all is well, and asks when something is wrong." : "repoguard only checks when you ask for it.",
    ...(dir === undefined && except.length ? [`${c.on ? "Off" : "On"} only for:`, ...except.map((p) => `  - ${p}`)] : []),
    ...(a.setting === "status" ? [] : [`Set in ${claudeFile()}. If a chat that is already open does not follow, open a new one.`]),
  ].join("\n");
}
