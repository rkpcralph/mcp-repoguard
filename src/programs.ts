import { type ExecFileOptions, execFile } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";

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

const exec = promisify(execFile);
/** Starts a program. A script is started with Node, because not every system can start one directly. */
export const start = (program: string, args: string[], options: ExecFileOptions & { encoding?: "utf8" }): Promise<{ stdout: string; stderr: string }> =>
  (/\.[cm]?js$/.test(program) ? exec(process.execPath, [program, ...args], options) : exec(program, args, options)) as Promise<{ stdout: string; stderr: string }>;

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
