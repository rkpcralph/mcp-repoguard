import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { awake, start } from "../src/programs.ts";

const dir = await mkdtemp(join(tmpdir(), "rg-programs-"));
const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const until = async (what: () => boolean) => { for (let i = 0; i < 100 && !what(); i++) await new Promise((r) => setTimeout(r, 100)); return what(); };
/** A scanner that starts a helper, which would go on for a minute. */
const slow = join(dir, "slow.mjs");
await writeFile(slow, `import { spawn } from "node:child_process"; import { writeFileSync } from "node:fs";
const c = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore" }); writeFileSync(process.argv[2], String(c.pid)); setTimeout(() => {}, 60000);`);
const helper = async (file: string) => { assert.ok(await until(() => existsSync(file))); await new Promise((r) => setTimeout(r, 100)); return Number(await readFile(file, "utf8")); };

test("gives what a program prints, and what went wrong", async () => {
  const say = join(dir, "say.mjs"); await writeFile(say, "console.log('é out'); console.error('oops'); process.exit(Number(process.argv[2]));");
  assert.deepEqual(await start(say, ["0"], {}), { stdout: "é out\n", stderr: "oops\n" });
  await assert.rejects(start(say, ["3"], {}), (e: any) => e.stdout === "é out\n" && e.stderr === "oops\n" && e.code === 3 && !e.killed);
  await assert.rejects(start(join(dir, "nothing-here"), [], {}), /ENOENT/);
  await assert.rejects(start(say, ["0"], { maxBuffer: 3 }), (e: any) => /too much/.test(e.message) && e.stdout === "");
});

test("time that the computer slept does not count", async () => {
  let extra = 0, slept = false, at = 0;
  const cancel = awake(30_000, () => { slept = true; }, () => Date.now() + extra), begin = Date.now();
  extra = 3600_000;
  await new Promise((r) => setTimeout(r, 1500));
  cancel(); assert.equal(slept, false, "an hour of sleep is not half a minute of work");
  awake(1000, () => { at = Date.now(); });
  assert.ok(await until(() => at > 0)); assert.ok(at - begin >= 2000);
});

test("a program that takes too long is stopped, with its helpers", async () => {
  const file = join(dir, "a.pid"), run = start(slow, [file], { timeout: 3000 }), pid = await helper(file);
  await assert.rejects(run, (e: any) => e.killed === true);
  assert.ok(await until(() => !alive(pid)));
});

test("when repoguard is stopped, its scanner stops too and nothing stays behind", { skip: process.platform === "win32" && "Windows cannot ask a program to stop" }, async () => {
  const file = join(dir, "b.pid"), at = join(dir, "b.folder"), me = join(dir, "me.ts");
  await writeFile(me, `import { start, withFolder } from ${JSON.stringify(new URL("../src/programs.ts", import.meta.url).href)}; import { writeFileSync } from "node:fs";
await withFolder("test", async (d) => { writeFileSync(${JSON.stringify(at)}, d); await start(${JSON.stringify(slow)}, [${JSON.stringify(file)}], {}); });`);
  const child = spawn(process.execPath, [me], { stdio: "ignore" }), pid = await helper(file), folder = await readFile(at, "utf8");
  assert.ok(alive(pid) && existsSync(folder));
  child.kill("SIGTERM");
  assert.ok(await until(() => !alive(pid) && !existsSync(folder)));
});
