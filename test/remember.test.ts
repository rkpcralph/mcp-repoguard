import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, test } from "node:test";
import { fake } from "./fake.ts";
import { scanCode } from "../src/tools.ts";

const J = JSON.stringify;
beforeEach(async () => { process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-")); process.env.REPOGUARD_TRIVY = "/nonexistent/trivy"; });

/** Reports line 2 of every file that holds "bad", and logs which files it was given. `extra` is put in the report. */
async function semgrep(extra = "{}") {
  const dir = await mkdtemp(join(tmpdir(), "rg-sg-"));
  process.env.REPOGUARD_SEMGREP = await fake(`const fs = require("fs"), files = fs.readdirSync(".").filter((f) => f !== ".semgrepignore").sort();
fs.appendFileSync(${J(dir)} + "/log", files.join() + "\\n");
console.log(JSON.stringify({ errors: [], paths: { scanned: files }, results: files.filter((f) => /bad/.test(fs.readFileSync(f, "utf8"))).map((path) => ({ check_id: "x.sql", path, start: { line: 2, col: 1 }, end: { line: 2 }, extra: { message: "m", lines: "SECRET LINE", severity: "ERROR", metadata: { category: "security", subcategory: ["vuln"], confidence: "HIGH", likelihood: "HIGH", impact: "HIGH", vulnerability_class: ["SQL Injection"], secretnote: "x" } } })), ...${extra} }));`, dir);
  return async () => (await readFile(join(dir, "log"), "utf8")).trim().split("\n");
}
const project = async (files: Record<string, string>) => { const root = await mkdtemp(join(tmpdir(), "rg-rem-")); for (const [f, t] of Object.entries(files)) await writeFile(join(root, f), t); return root; };

test("only changed files are read again, and the result stays complete", async () => {
  const path = await project({ "a.go": "x\nbad\n", "b.go": "x\ngood\n" }), log = await semgrep();
  const first = await scanCode({ path });
  assert.match(first, /^SUSPICIOUS CODE: 1 [^]*a\.go:2/);
  assert.doesNotMatch(first, /Unchanged:/);
  assert.match(await scanCode({ path }), /^SUSPICIOUS CODE: 1 [^]*Unchanged: 2 of 2 files[^]*a\.go:2/);
  assert.deepEqual(await log(), ["a.go,b.go"]);
  await writeFile(join(path, "b.go"), "x\nbad\n");
  assert.match(await scanCode({ path }), /^SUSPICIOUS CODE: 2 [^]*Unchanged: 1 of 2 files/);
  await writeFile(join(path, "a.go"), "x\nfixed\n");
  assert.match(await scanCode({ path }), /^SUSPICIOUS CODE: 1 [^]*b\.go:2/);
  assert.deepEqual(await log(), ["a.go,b.go", "b.go", "a.go"]);
  // No code is kept on disk.
  const cache = process.env.REPOGUARD_CACHE_DIR!, kept = (await Promise.all((await readdir(cache)).map((f) => readFile(join(cache, f), "utf8")))).join();
  assert.match(kept, /SQL Injection/);
  assert.doesNotMatch(kept, /SECRET LINE|secretnote|fixed/);
});

test("another Semgrep, an old result or an unfinished one is not used", async () => {
  const path = await project({ "a.go": "x\nbad\n" });
  await semgrep(); await scanCode({ path });
  const other = await semgrep(); await scanCode({ path });
  assert.equal((await other()).length, 1);
  const cache = process.env.REPOGUARD_CACHE_DIR!;
  for (const f of await readdir(cache)) await writeFile(join(cache, f), (await readFile(join(cache, f), "utf8")).replace(/"at":\d+/g, `"at":${Date.now() - 25 * 3600_000}`));
  await scanCode({ path });
  assert.equal((await other()).length, 2);
  // Every scan of a file that was not finished is tried twice, so four rounds for two scans.
  const late = await semgrep('{ time: { fixpoint_timeouts: [{ location: { path: "a.go" } }] } }');
  for (let i = 0; i < 2; i++) assert.match(await scanCode({ path }), /a\.go: partly checked/);
  assert.equal((await late()).length, 4);
  const unread = await semgrep("{ paths: { scanned: [] }, results: [] }");
  for (let i = 0; i < 2; i++) assert.match(await scanCode({ path }), /a\.go: not read by Semgrep/);
  assert.equal((await unread()).length, 2);
});
