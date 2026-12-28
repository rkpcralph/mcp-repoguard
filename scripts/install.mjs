// Copies the built server to local disk, so it keeps working when this folder is on an unmounted network share.
import { existsSync, readdirSync } from "node:fs";
import { copyFile, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
const dir = join(homedir(), ".local", "share", "repoguard");
const target = join(dir, "server.mjs");
await mkdir(dir, { recursive: true });
await copyFile(new URL("../dist/server.mjs", import.meta.url), target);
// Homebrew's real path contains the version and disappears on upgrade; its bin link does not.
const brew = process.execPath.replace(/\/Cellar\/node[^/]*\/.*$/, "/bin/node");
const node = existsSync(brew) ? brew : process.execPath;
const windows = process.platform === "win32", names = windows ? ["claude.exe", "claude.cmd", "claude.ps1"] : ["claude"];
/** The editor extension brings its own claude, which a terminal does not know about. The newest one is used. */
const inEditor = () => [".vscode", ".vscode-insiders", ".vscode-server", ".cursor", ".windsurf"].flatMap((editor) => {
  const extensions = join(homedir(), editor, "extensions");
  try {
    return readdirSync(extensions).filter((n) => n.startsWith("anthropic.claude-code-")).sort((a, b) => b.localeCompare(a, "en", { numeric: true }))
      .map((n) => join(extensions, n, "resources", "native-binary", windows ? "claude.exe" : "claude"));
  } catch { return []; }
}).find((p) => existsSync(p));
const known = (process.env.PATH ?? "").split(delimiter).some((d) => d && names.some((n) => existsSync(join(d, n))));
const found = known ? undefined : inEditor();
// PowerShell only starts a quoted path with & in front.
const claude = found ? `${windows ? "& " : ""}"${found}"` : "claude";
console.log(`Installed ${target}\n\nThe first time, run this command to make it available in every project:\n  ${claude} mcp add --scope user repoguard -- "${node}" "${target}"\n\nIf it was installed before, that is not needed. Open a new chat to use this version.`);
if (!known && !found) console.log("\nThe claude command was not found on this computer. Install Claude Code first, or open a new terminal and try again.");
