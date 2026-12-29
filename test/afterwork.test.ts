import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { afterWork, lastResult } from "../src/afterwork.ts";
import type { CodeScan } from "../src/code.ts";
import { interactive } from "../src/interactive.ts";

const temp = (name: string) => mkdtemp(join(tmpdir(), `rg-${name}-`));
process.env.REPOGUARD_CONFIG_DIR = await temp("config");
process.env.CLAUDE_CONFIG_DIR = await temp("claude");
process.env.REPOGUARD_CACHE_DIR = await temp("cache");

let seen: string[][] = [];
/** Stands in for Semgrep: every line with BAD is a mistake. */
const scan = (async (root: string, _t: unknown, change: { exactly: Set<string> }): Promise<CodeScan> => {
  const files = [...change.exactly].map((f) => f.slice(f.lastIndexOf("/") + 1).split("\\").at(-1)!).sort(); seen.push(files);
  const { readFile } = await import("node:fs/promises"), issues: any[] = [];
  for (const f of files) (await readFile(join(root, f), "utf8")).split("\n").forEach((l, i) => { if (l.includes("BAD")) issues.push({ id: `code-x-${f}-${l}`, rule: "x", kind: "X", file: f, line: i + 1, message: "wrong", priority: "soon", sure: l.includes("maybe") ? "possible" : l.includes("weak") ? "hint" : "likely" }); });
  return { issues, files: files.length, generated: 0, thirdParty: 0, tests: 0, partly: 0, reused: 0, gaps: [] };
}) as any;
async function repo() {
  const dir = await temp("work"), git = (...a: string[]) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...a], { stdio: "pipe" });
  git("init", "-q"); await writeFile(join(dir, "old.js"), "BAD old\n"); git("add", "."); git("commit", "-q", "-m", "1");
  return { dir, git, put: async (f: string, t: string) => { await writeFile(join(dir, f), t); await new Promise((r) => setTimeout(r, 30)); }, stop: (now?: number) => afterWork(JSON.stringify({ hook_event_name: "Stop", cwd: dir }), scan, now), next: async () => { const o = await lastResult(JSON.stringify({ hook_event_name: "UserPromptSubmit", cwd: dir })); return o ? JSON.parse(o).systemMessage : ""; } };
}

test("new code: quiet when off, one OK line when fine, wakes Claude once for something new", async () => {
  await interactive({ setting: "off" });
  const r = await repo(); await r.put("a.js", "BAD 1\n"); seen = [];
  assert.equal(await r.stop(), ""); assert.equal(await r.next(), ""); assert.equal(seen.length, 0);
  await interactive({ setting: "on" });
  const first = await r.stop();
  assert.match(first, /a\.js:1 \(likely\): wrong/); assert.match(first, /false alarm/); assert.deepEqual(seen, [["a.js"]]);
  assert.match(await r.next(), /^🟠 repoguard: 1 place/); assert.equal(await r.next(), "", "shown once");
  assert.equal(await r.stop(), ""); assert.equal(seen.length, 1, "nothing changed, so nothing is scanned");
  await r.put("a.js", "BAD 1\nfine\n"); assert.equal(await r.stop(), "", "already told");
  assert.equal(await r.next(), "🟢 repoguard OK: no mistakes found in 1 changed code file(s)");
  await r.put("old.js", "BAD old\nmore\nBAD weak\n"); assert.equal(await r.stop(), "", "old mistakes and weak hints do not interrupt");
  await r.put("note.md", "BAD\n"); await r.next(); assert.equal(await r.stop(), ""); assert.equal(await r.next(), "");
});

test("new code that Claude already committed is checked too", async () => {
  await interactive({ setting: "on" });
  const r = await repo(); await r.put("a.js", "ok\n"); assert.equal(await r.stop(), "");
  await r.put("b.js", "BAD maybe\n"); r.git("add", "."); r.git("commit", "-q", "-m", "2");
  assert.match(await r.stop(), /b\.js:1 \(possible\)/);
});

test("it stops waking Claude when fixing does not work out, and leaves the code check out when asked", async () => {
  await interactive({ setting: "on" });
  const r = await repo(), out: boolean[] = [];
  for (let i = 0; i < 5; i++) { await r.put("a.js", `BAD ${i}\n`); out.push(!!(await r.stop())); }
  assert.deepEqual(out, [true, true, true, false, false]); assert.match(await r.next(), /a\.js:1\. Ask Claude/);
  await interactive({ setting: "on", code: false }); await r.put("a.js", "BAD z\n"); seen = [];
  assert.equal(await r.stop(), ""); assert.equal(seen.length, 0);
});
