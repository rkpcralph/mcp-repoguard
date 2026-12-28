import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { beforeEach, test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { cli } from "../src/cli.ts";
import { checkPlan } from "../src/compat.ts";
import { collectDeps } from "../src/lockfiles.ts";
import { composerSatisfies } from "../src/ranges.ts";
import { changedFiles } from "../src/secrets.ts";
import { fullCheck, scanCode, scanSecretsTool } from "../src/tools.ts";
import { findUsage } from "../src/usage.ts";

const J = JSON.stringify, KEY = "AKIA" + "ABCDEFGHIJKLMNOP", KEY2 = "AKIA" + "QRSTUVWXYZ234567";
async function put(root: string, files: Record<string, string>) { for (const [f, text] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); } }
async function project(files: Record<string, string>) { const root = await realpath(await mkdtemp(join(tmpdir(), "rg-chg-"))); await put(root, files); return root; }
const git = (dir: string, ...a: string[]) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...a], { stdio: ["ignore", "pipe", "ignore"] }).toString();
async function repo(files: Record<string, string>) { const root = await project(files); git(root, "init", "-qb", "main"); git(root, "add", "-A"); git(root, "commit", "-qm", "one"); return root; }
const names = async (root: string, base?: string) => { const c = await changedFiles(root, [], base ? { base } : {}); return { files: [...c.files].map((f) => relative(root, f)).sort(), staged: c.staged.map((s) => relative(root, s.path)) }; };
beforeEach(async () => { process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-")); process.env.REPOGUARD_TRIVY = "/nonexistent/trivy"; process.env.REPOGUARD_SEMGREP = "/nonexistent/semgrep"; globalThis.fetch = (async () => new Response("", { status: 404 })) as typeof fetch; });

test("changed files: staged, unstaged, new, on a branch, in a subfolder and before the first commit", async () => {
  const root = await repo({ "a.js": "1", "b.js": "1", "sub/c.js": "1", "same.js": "1", "gone.js": "1" });
  assert.deepEqual((await names(root)).files, []);
  await put(root, { "a.js": "22", "b.js": "22", "sub/c.js": "22", "sub/new é.js": "1" });
  git(root, "add", "b.js");
  assert.deepEqual(await names(root), { files: ["a.js", "b.js", "sub/c.js", "sub/new é.js"], staged: [] });
  assert.deepEqual((await names(join(root, "sub"))).files, ["c.js", "new é.js"]);
  git(root, "checkout", "-qb", "work"); git(root, "add", "-A"); git(root, "commit", "-qm", "two");
  assert.deepEqual((await names(root)).files, []);
  assert.equal((await names(root, "main")).files.length, 4);
  await assert.rejects(names(root, "--output=x"), /not a valid branch/);
  await assert.rejects(names(root, "nope"), /cannot compare with nope/);
  await assert.rejects(names(await project({ "a.js": "1" })), /git repository/);
  const empty = await project({ "a.js": "1" }); git(empty, "init", "-q");
  assert.deepEqual((await names(empty)).files, ["a.js"]);
  git(empty, "add", "-A");
  assert.deepEqual((await names(empty)).files, ["a.js"]);
});

test("changed files: the repository's own filters and file watcher are not started", async () => {
  // The second repository keeps its attributes out of sight, and names its filter to confuse a command line.
  for (const [place, filter] of [[".gitattributes", "evil"], [".git/info/attributes", "e=v.il"]] as const) for (const kind of ["clean", "process"]) {
    const root = await repo({ "a.txt": "1", "b.txt": "1" });
    const mark = join(root, ".git", "ran");
    await put(root, { [place]: `*.txt filter=${filter} diff=evil\n` });
    for (const k of [`filter.${filter}.${kind}`, "diff.evil.textconv", "core.fsmonitor"]) git(root, "config", k, `touch '${mark}'; cat`);
    git(root, "config", `filter.${filter}.required`, "true");
    await put(root, { "a.txt": "2" });
    const { files } = await names(root);
    assert.ok(files.includes("a.txt"));
    await scanSecretsTool({ path: root, changed: true });
    await assert.rejects(readFile(mark), /ENOENT/, `${place} ${kind}`);
  }
});

test("scan_secrets: only changed files, including what is staged but no longer on disk", async () => {
  const root = await repo({ "old.js": `a="${KEY}"`, "new.js": "1", "clean.js": "1" });
  assert.match(await scanSecretsTool({ path: root, changed: true }), /^NOTHING TO CHECK: no readable files changed/);
  await put(root, { "new.js": `b="${KEY2}"` });
  git(root, "add", "-A");
  await put(root, { "new.js": "removed again" });
  const out = await scanSecretsTool({ path: root, changed: true });
  assert.match(out, /^FOUND: 1 possible secret\(s\) in 1 changed files[^]*new\.js:1[^]*in the staged version/);
  assert.doesNotMatch(out, /old\.js/);
  await assert.rejects(scanSecretsTool({ path: root, changed: true, history: true }), /not both/);
});

test("scan_code: an unchanged file still teaches the escaping helpers", async () => {
  const root = await repo({ "lib.php": "<?php\nfunction esc_it($s) { return htmlspecialchars($s); }\n", "a.php": "<?php\nq();\n" });
  await put(root, { "a.php": "<?php\nqq();\n" });
  const dir = await mkdtemp(join(tmpdir(), "rg-sg-")), p = join(dir, "semgrep");
  await writeFile(p, `#!${process.execPath}
const fs = require("fs"), files = fs.readdirSync(".").filter((f) => f !== ".semgrepignore"), rules = process.argv.filter((a) => a.endsWith("own.yml"));
fs.writeFileSync(${J(dir)} + "/log", files.join() + fs.readFileSync(rules[0]));
console.log(JSON.stringify({ results: [], errors: [], paths: { scanned: files } }));`);
  await chmod(p, 0o755);
  process.env.REPOGUARD_SEMGREP = p;
  assert.match(await scanCode({ path: root, changed: true }), /^CLEAN: no likely mistakes in 1 files/);
  const log = await readFile(join(dir, "log"), "utf8");
  assert.match(log, /^a\.php\{/);
  assert.match(log, /esc_it/);
});

test("every check says what is new since the last scan", async () => {
  const root = await project({ "a.js": `a="${KEY}"` });
  assert.doesNotMatch(await scanSecretsTool({ path: root }), /Since the last scan|NEW/);
  assert.match(await scanSecretsTool({ path: root }), /Since the last scan[^\n]*no changes/);
  await put(root, { "b.js": `a="${KEY2}"`, "a.js": "1" });
  assert.match(await scanSecretsTool({ path: root }), /1 new, 1 no longer found[^]*\| NEW b\.js:1/);
  await fullCheck({ path: root });
  await put(root, { "c.js": `a="${KEY}"` });
  assert.match(await fullCheck({ path: root }), /\*\*Since the last scan\*\*\n\n- Secrets: 1 new, 0 no longer found/);
});

test("command line: exit codes, choices and formats", async () => {
  const bad = await repo({ "a b.js": `x\na="${KEY}"` }), good = await repo({ "a.js": "1" });
  const code = async (...a: string[]) => (await cli(["check", ...a])).code;
  assert.equal(await code(good, "--only", "secrets"), 0);
  assert.equal(await code(bad, "--only", "secrets"), 1);
  assert.equal(await code(bad, "--only", "secrets", "--fail-on", "now"), 0);
  assert.equal(await code(bad, "--only", "secrets", "--fail-on", "never"), 0);
  assert.equal(await code(bad, "--changed", "--only", "secrets"), 0);
  assert.equal(await code(good, "--only", "code"), 2); // Semgrep does not run here
  for (const wrong of [["--only", "nope"], ["--fail-on", "x"], ["--nope"], ["--format", "x"], ["--changed", "--only", "config"], ["--only", "image"], [good, good]]) assert.equal(await code(...wrong), 2, wrong.join(" "));
  assert.equal((await cli(["scan"])).code, 2);
  assert.match((await cli(["check", good, "--only", "secrets"])).out, /^🟢 repoguard \| ALL CLEAR for secrets\n/);
  const s = JSON.parse((await cli(["check", bad, "--only", "secrets", "--format", "sarif"])).out), hit = s.runs[0].results[0];
  assert.deepEqual([s.version, hit.level, hit.ruleId, hit.locations[0].physicalLocation], ["2.1.0", "error", "secret-aws-access-key", { artifactLocation: { uri: "a%20b.js" }, region: { startLine: 2 } }]);
  const j = await cli(["check", bad, "--only", "secrets", "--format", "json"]);
  assert.equal(JSON.parse(j.out).findings[0].file, "a b.js");
  assert.ok(!j.out.includes(KEY));
});

test("a git hook stops a commit with a secret, also with git commit -a", async () => {
  const root = await repo({ "a.js": "1", "sub/b.js": "1" });
  const server = join(import.meta.dirname, "..", "src", "server.ts");
  await writeFile(join(root, ".git", "hooks", "pre-commit"), `#!/bin/sh\nexec '${process.execPath}' '${server}' check --changed --only secrets\n`); await chmod(join(root, ".git", "hooks", "pre-commit"), 0o755);
  await put(root, { "a.js": "22" });
  git(root, "commit", "-qam", "fine");
  await put(root, { "sub/b.js": `a="${KEY}"` });
  assert.throws(() => git(root, "commit", "-qam", "leak"));
  assert.throws(() => git(join(root, "sub"), "commit", "-qm", "leak", "b.js"));
  assert.equal(git(root, "log", "--format=%s").trim(), "fine\none");
});

test("the server reports progress to clients that ask for it", async () => {
  const root = await project({ "a.js": "1" });
  const client = new Client({ name: "t", version: "0" }), heard: string[] = [];
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [join(import.meta.dirname, "..", "src", "server.ts")], cwd: root, env: { ...process.env as Record<string, string>, REPOGUARD_UPDATE_CHECK: "off" } }));
  try {
    const r: any = await client.callTool({ name: "full_check", arguments: {} }, undefined, { onprogress: (p) => heard.push(String(p.message)) });
    assert.match(r.content[0].text, /repoguard \|/);
    assert.ok(heard.some((m) => /^5 of 5 checks done/.test(m)), heard.join());
  } finally { await client.close(); }
});

test("Python: import names come from the virtual environment", async () => {
  const site = ".venv/lib/python3.13/site-packages";
  const root = await project({
    [`${site}/Odd_Name-1.0.dist-info/RECORD`]: "odd/__init__.py,x,1\nodd/deep/__init__.py,x,1\nsingle.py,x,1\ntests/__init__.py,x,1\n", [`${site}/google_cloud_storage-1.0.dist-info/RECORD`]: "google/cloud/storage/__init__.py,x,1\ngoogle/cloud/storage/a/__init__.py,x,1\n",
    [`${site}/google_other-1.0.dist-info/RECORD`]: "google/other/__init__.py,,\n", [`${site}/legacy-1.0.dist-info/top_level.txt`]: "oldname\n",
    "a.py": "import odd.deep\n", "b.py": "from google.cloud import (storage, x)\n", "c.py": "import oldname as o\n", "tests.py": "import tests\n",
  });
  const { usage } = await findUsage(root, ["odd-name", "google-cloud-storage", "google-other", "legacy"].map((name) => ({ ecosystem: "PyPI", name })), [join(root, ".venv")]);
  assert.deepEqual([...usage.values()].map((u) => u.places.join()), ["a.py:1", "b.py:1", "", "c.py:1"]);
});

test("Composer version rules", () => {
  for (const [v, spec, want] of [
    ["1.9.0", "~1.2", true], ["2.0.0", "~1.2", false], ["1.3.0", "~1.2.3", false], ["1.2.9", "~1.2.3", true], ["1.9.0", "^1.2", true], ["2.0.0", "^1.2", false], ["0.4.0", "^0.3", false], ["0.3.9", "^0.3.1", true], ["7.1.0", "^6.4|^7.0", true],
    ["3.0.0", "^1.0 || ^2.0", false], ["2.5.0", ">=2.1 <3.0", true], ["2.5.0", ">= 2.1, < 2.5", false], ["2.0.0-beta1", "<2.0", false], ["1.2.7", "1.2.*", true], ["1.3.0", "1.2.*", false], ["5.0.0", "*", true], ["2.0.5", "1.0 - 2.0", true], ["2.1.0", "1.0 - 2.0", false],
    ["1.0.0", "dev-main", undefined], ["1.0.0", "dev-main || ^1.0", true], ["6.4.1", "^6.4@dev", true], ["1.2.0", "v1.2.0", true], ["1.2.0", "!=1.2.0", false],
  ] as const) assert.equal(composerSatisfies(v, spec), want, `${v} ${spec}`);
});

test("PHP: conflicts from users, refusals and the PHP version", async () => {
  const from = "https://packagist.org/downloads/";
  const packagist: Record<string, any[]> = {
    // Later entries only say what differs from the one before.
    "x/a": [{ version: "v3.0.0", require: { php: ">=8.2", "x/c": "^2" } }, { version: "v2.0.0", require: { php: ">=8.1" } }, { version: "v1.0.0", require: "__unset" }],
    "x/b": [{ version: "1.1.0", require: { "x/a": "^1 || ^2" } }, { version: "1.0.0", require: { "x/a": "^1.0" } }], "x/c": [{ version: "1.0.0" }], "x/d": [{ version: "1.0.0", conflict: { "x/a": "<1" } }],
  };
  globalThis.fetch = (async (u: string) => { const n = /p2\/(.+)\.json$/.exec(String(u))?.[1] ?? ""; return packagist[n] ? new Response(J({ packages: { [n]: packagist[n] } })) : new Response("", { status: 404 }); }) as typeof fetch;
  const lock = (more: object = {}) => J({ packages: [
    { name: "x/a", version: "v1.0.0" }, { name: "x/b", version: "1.0.0", require: { "x/a": "^1.0" } }, { name: "x/c", version: "1.0.0" }, { name: "x/d", version: "1.0.0", conflict: { "x/a": ">=3" } },
  ].map((p) => ({ ...p, "notification-url": from })), ...more });
  const judge = async (version: string, lockfile: string, php = "^8.1") => {
    const project_ = await collectDeps(await project({ "composer.json": J({ require: { php, "x/a": "^1", "x/b": "^1" } }), "composer.lock": lockfile }));
    return (await checkPlan(project_, [{ dep: project_.deps.find((d) => d.name === "x/a")!, version }], [])).values().next().value!;
  };
  const two = await judge("2.0.0", lock());
  assert.equal(two.state, "conflict");
  assert.match(two.notes.join(), /x\/b 1\.0\.0 needs x\/a \^1\.0: upgrade x\/b to 1\.1\.0 together with it/);
  const three = (await judge("3.0.0", lock())).notes.join("\n");
  assert.match(three, /needs x\/c \^2, but 1\.0\.0 is installed[^]*x\/d 1\.0\.0 refuses x\/a >=3[^]*needs PHP >=8\.2, and composer\.json also accepts 8\.1/);
  assert.match((await judge("2.0.0", lock({ "platform-overrides": { php: "8.0.2" } }))).notes.join(), /needs PHP >=8\.1, but this project is set to 8\.0\.2/);
  assert.equal((await judge("1.0.0", lock())).state, "ok");
  assert.match((await judge("9.0.0", lock())).notes.join(), /not published on Packagist/);
});
