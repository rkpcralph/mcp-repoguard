import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { existsSync, rmSync, statSync } from "node:fs";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";

const windows = process.platform === "win32";
const usual = (): string[] => {
  const home = homedir();
  if (!windows) return ["/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin", "/usr/bin", "/snap/bin", join(home, ".local", "bin"), join(home, ".docker", "bin")];
  const local = process.env.LOCALAPPDATA ?? join(home, "AppData", "Local"), programs = process.env.ProgramFiles ?? "C:\\Program Files";
  return [join(local, "Microsoft", "WinGet", "Links"), join(home, "scoop", "shims"), join(process.env.ProgramData ?? "C:\\ProgramData", "chocolatey", "bin"), join(home, ".local", "bin"), join(programs, "Git", "cmd"), join(programs, "Docker", "Docker", "resources", "bin")];
};

/**
 * The full path of a program. Editors often start servers without the shell's PATH, so the usual places are searched too. Relative PATH
 * entries are ignored, and a bare name is never started: Windows would first look in the scanned project itself.
 */
export function findProgram(name: string): string | undefined {
  const path = process.env.PATH ?? process.env.Path ?? "";
  return [...path.split(delimiter).map((d) => d.replace(/^"(.*)"$/, "$1")), ...usual()].filter((d) => isAbsolute(d)).map((d) => join(d, windows ? `${name}.exe` : name))
    .find((p) => { try { return existsSync(p) && statSync(p).isFile(); } catch { return false; } });
}
let gitPath: string | undefined;
/** Where git is. Without git this is a path that does not exist, so starting it fails in the normal way. */
export const git = () => (gitPath ??= findProgram("git")) ?? resolve("/", "git-is-not-installed");

/** What has to be stopped and removed when repoguard itself is stopped halfway. */
const running = new Set<ChildProcess>(), folders = new Set<string>();
/** Scanners start helpers of their own, which would go on working for minutes, so the whole group is stopped. */
function stop(child: ChildProcess) {
  if (!child.pid) return;
  if (windows) spawnSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "taskkill.exe"), ["/pid", String(child.pid), "/t", "/f"], { stdio: "ignore", windowsHide: true, timeout: 10_000 });
  else try { process.kill(-child.pid, "SIGKILL"); } catch { /* already gone */ }
}
let watching = false;
function watch() {
  if (watching) return;
  watching = true;
  process.on("exit", () => { for (const c of running) stop(c); for (const f of folders) try { rmSync(f, { recursive: true, force: true }); } catch { /* the system clears its temporary folder itself */ } });
  for (const [signal, n] of [["SIGINT", 2], ["SIGTERM", 15], ["SIGHUP", 1]] as const) process.on(signal, () => process.exit(128 + n));
}
/** A temporary folder that is always removed again, unless repoguard is stopped by force. */
export async function withFolder<T>(name: string, use: (dir: string) => Promise<T>): Promise<T> {
  watch();
  const dir = await realpath(await mkdtemp(join(tmpdir(), `repoguard-${name}-`)));
  folders.add(dir);
  try { return await use(dir); } finally { await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); folders.delete(dir); }
}

/** Calls back after this much time, not counting the time that the computer slept: a laptop that is closed during a scan must not make it fail. */
export function awake(ms: number, done: () => void, now = () => Date.now()): () => void {
  const step = Math.min(1000, ms); let left = ms, last = now();
  const timer = setInterval(() => { const t = now(); left -= Math.min(Math.max(0, t - last), step * 5); last = t; if (left <= 0) { clearInterval(timer); done(); } }, step);
  return () => clearInterval(timer);
}

export interface StartOptions { cwd?: string; env?: NodeJS.ProcessEnv; timeout?: number; maxBuffer?: number }
/** Starts a program and waits for it. A script is started with Node, because not every system can start one directly. */
export function start(program: string, args: string[], { cwd, env, timeout, maxBuffer = 1024 * 1024 }: StartOptions): Promise<{ stdout: string; stderr: string }> {
  watch();
  const script = /\.[cm]?js$/.test(program);
  return new Promise((done, fail) => {
    const child = spawn(script ? process.execPath : program, script ? [program, ...args] : args, { cwd, env, detached: !windows, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const out: Buffer[] = [], err: Buffer[] = []; let size = 0, killed = false, full = false, ended = false;
    running.add(child);
    const cancel = timeout ? awake(timeout, () => { killed = true; stop(child); }) : undefined;
    const take = (list: Buffer[]) => (b: Buffer) => { size += b.length; if (size > maxBuffer) { full = true; stop(child); } else list.push(b); };
    child.stdout.on("data", take(out)); child.stderr.on("data", take(err));
    const end = (problem?: string, code?: unknown) => {
      if (ended) return;
      ended = true; cancel?.(); running.delete(child);
      const stdout = Buffer.concat(out).toString("utf8"), stderr = Buffer.concat(err).toString("utf8");
      if (problem) fail(Object.assign(new Error(problem + (stderr ? `\n${stderr}` : "")), { stdout: full ? "" : stdout, stderr, killed, code })); else done({ stdout, stderr });
    };
    child.on("error", (e) => end(e.message, (e as NodeJS.ErrnoException).code));
    child.on("close", (code, signal) => end(full ? "it printed too much" : killed || code !== 0 ? `Command failed (${signal ?? code}): ${program}` : undefined, code));
  });
}

type Tool = "trivy" | "semgrep";
/** How to install or update a scanner on this system, following what its makers advise. */
export function howTo(what: "install" | "upgrade", tool: Tool, program = ""): string {
  if (what === "upgrade" && /[\\/](homebrew|Cellar|\.?linuxbrew)[\\/]/i.test(program)) return `brew upgrade ${tool}`;
  if (what === "upgrade" && /[\\/]scoop[\\/]/i.test(program)) return `scoop update ${tool}`;
  if (process.platform === "darwin") return `brew ${what} ${tool}`;
  if (tool === "semgrep") return `pipx ${what} semgrep`;
  if (windows) return `winget ${what} AquaSecurity.Trivy`;
  return "see https://trivy.dev/docs/latest/getting-started/installation/";
}
