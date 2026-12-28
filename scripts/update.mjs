// Updates repoguard's own building blocks. The installed copy is only replaced when every check passes.
import { execFileSync } from "node:child_process";
import { copyFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("..", import.meta.url));
const run = (cmd, ...args) => { console.log(`> ${cmd} ${args.join(" ")}`); execFileSync(cmd, args, { cwd: root, stdio: "inherit", shell: process.platform === "win32" && cmd === "npm" }); };
const files = ["package.json", "package-lock.json", "dist/server.mjs", "THIRD-PARTY-NOTICES.md"].map((f) => root + f);
for (const f of files) copyFileSync(f, `${f}.bak`);
let ok = false;
try {
  // Skip versions younger than a week: most hijacked releases are found within days.
  const before = new Date(Date.now() - 7 * 86_400_000).toISOString();
  run("npm", "update", "--ignore-scripts", `--before=${before}`);
  run("npm", "audit");
  run("npm", "run", "typecheck");
  run("npm", "test");
  run("npm", "run", "build");
  run("node", "scripts/install.mjs");
  ok = true;
} catch (e) {
  for (const f of files) copyFileSync(`${f}.bak`, f);
  console.error(`\nUpdate stopped, the previous version is kept: ${e.message}`);
  process.exitCode = 1;
} finally {
  for (const f of files) rmSync(`${f}.bak`, { force: true });
}
if (ok) console.log("\nrepoguard is up to date. Open a new chat to use it.");
