// Copies the built server to local disk, so it keeps working when this folder is on an unmounted network share.
import { existsSync } from "node:fs";
import { copyFile, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
const dir = join(homedir(), ".local", "share", "repoguard");
const target = join(dir, "server.mjs");
await mkdir(dir, { recursive: true });
await copyFile(new URL("../dist/server.mjs", import.meta.url), target);
// Homebrew's real path contains the version and disappears on upgrade; its bin link does not.
const brew = process.execPath.replace(/\/Cellar\/node[^/]*\/.*$/, "/bin/node");
const node = existsSync(brew) ? brew : process.execPath;
console.log(`Installed ${target}\n\nMake it available in every project:\n  claude mcp add --scope user repoguard -- "${node}" "${target}"`);
