import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { beforeEach, test } from "node:test";
import { harmless, rate } from "../src/code.ts";
import { escapers } from "../src/php.ts";
import { ownRules } from "../src/rules.ts";
import { acceptRisk, fullCheck, scanCode } from "../src/tools.ts";
import { fake } from "./fake.ts";

const J = JSON.stringify;
async function project(files: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), "rg-code-"));
  for (const [f, text] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  return root;
}
beforeEach(async () => { process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-")); process.env.REPOGUARD_TRIVY = "/nonexistent/trivy"; });

/** A stand-in for Semgrep: answers with the reports in turn and logs its arguments, environment and the files it was given. */
async function fakeSemgrep(...reports: unknown[]) {
  const dir = await mkdtemp(join(tmpdir(), "rg-semgrep-"));
  await writeFile(join(dir, "reports.json"), J(reports));
  process.env.REPOGUARD_SEMGREP = await fake(`const fs = require("fs"), dir = ${J(dir)}, log = dir + "/log.json", old = fs.existsSync(log) ? JSON.parse(fs.readFileSync(log)) : [];
const files = fs.readdirSync(".", { recursive: true }).filter((f) => fs.statSync(f).isFile() && f !== ".semgrepignore").map((f) => f.split(require("path").sep).join("/")).sort();
fs.writeFileSync(log, JSON.stringify([...old, { args: process.argv.slice(2), files, ignore: fs.readFileSync(".semgrepignore", "utf8"), token: process.env.SEMGREP_APP_TOKEN ?? null }]));
const r = JSON.parse(fs.readFileSync(dir + "/reports.json"))[old.length];
if (typeof r === "string") { console.error(r); process.exit(2); }
console.log(JSON.stringify({ results: [], errors: [], paths: { scanned: files }, ...r }));
`, dir);
  return async () => JSON.parse(await readFile(join(dir, "log.json"), "utf8")) as { args: string[]; files: string[]; ignore: string; token: string | null }[];
}
const hit = (path: string, line: number, confidence = "HIGH", more: object = {}, rule = "x.y.sql") => ({
  check_id: rule, path, start: { line, col: 1 }, end: { line }, extra: { message: "Bad | thing", severity: "ERROR", metadata: { category: "security", subcategory: ["vuln"], confidence, likelihood: "HIGH", impact: "HIGH", vulnerability_class: ["SQL Injection"], ...more } },
});

test("only high-confidence findings are urgent, and weak ones never become work", () => {
  assert.deepEqual(rate({ subcategory: ["vuln"], confidence: "HIGH", impact: "HIGH", likelihood: "MEDIUM" }, "ERROR"), { priority: "soon", sure: "likely" });
  assert.deepEqual(rate({ subcategory: ["vuln"], confidence: "HIGH", impact: "LOW", likelihood: "HIGH" }, "ERROR"), { priority: "planned", sure: "likely" });
  assert.deepEqual(rate({ subcategory: ["vuln"], confidence: "MEDIUM", impact: "HIGH", likelihood: "HIGH" }, "ERROR"), { priority: "review", sure: "possible" });
  assert.deepEqual(rate({ subcategory: ["audit"], confidence: "LOW", impact: "HIGH" }, "ERROR"), { priority: "review", sure: "possible" });
  assert.deepEqual(rate({ subcategory: ["audit"], confidence: "LOW", impact: "HIGH" }, "WARNING"), { priority: "routine", sure: "hint" });
});

test("known harmless matches", () => {
  const seo = '<link rel="canonical" href="https://a.example/">';
  assert.equal(harmless("a.missing-integrity", seo, seo), true);
  for (const s of ['<script src="https://cdn.example/x.js">', '<link rel="stylesheet" href="https://cdn.example/x.css">', "<link\n href='//c' rel=preload>"]) assert.equal(harmless("a.missing-integrity", s, s), false, s);
  assert.equal(harmless("a.django-no-csrf-token", "<form method=post>{% csrf_token %}", ""), true);
  assert.equal(harmless("a.django-no-csrf-token", "<form method=post>", "{% csrf_token %}"), false);
  assert.equal(harmless("a.django-no-csrf-token", "<form><input name=csrfmiddlewaretoken value=\"{{ csrf_token }}\">", ""), true);
  for (const s of [`$h = '<select name="a">' . $_GET["x"] . '</select>';`, '$h = "<p>Update " . $x . "</p>";']) assert.equal(harmless("a.tainted-sql-string", s, s), true, s);
  for (const s of ['$q = "SELECT * FROM t WHERE id=" . $x;', '$q = "SELECT \'<b>\' FROM t WHERE id=" . $x;', '$q = "DELETE FROM t WHERE n=\'<b >" . $x;', '$q = "SELECT " . $x;', '$q = "<b>" . "UPDATE t SET a=" . $x;']) assert.equal(harmless("a.tainted-sql-string", s, s), false, s);
  assert.equal(harmless("a.use-defused-xml", "", "from xml.sax.saxutils import escape\nescape(x)"), true);
  assert.equal(harmless("a.use-defused-xml", "", "root = ET.fromstring(data)"), false);
});

test("finds the project's own escaping helpers, and nothing that only looks like one", () => {
  const php = `<?php
function h(?string $s): string { return htmlspecialchars((string) $s, ENT_QUOTES); }
$e = fn($x) => htmlentities($x);
$g = function ($s) use ($c): string { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); };
$H = fn($x) => htmlspecialchars($x);
function raw($s) { return $s; }
function late($s) { $x = $s; return htmlspecialchars('a') ; }`;
  assert.deepEqual(escapers(php).sort(), ["$e", "$g", "h"]);
  assert.deepEqual(escapers("<?php function half($a, $b) { return htmlspecialchars($a) . $b; }"), []);
  assert.deepEqual(escapers("<?php $half = fn($a, $b) => htmlspecialchars($a) . f($b);"), []);
  assert.match(ownRules(["h"]), /"pattern":"h\(\.\.\.\)"/);
});

test("scan_code: what is scanned, how it is run and how it is shown", async () => {
  const path = await project({
    "build/a.php": "<?php\nfunction h($s) { return htmlspecialchars($s); }\nq();\nq();\n", "empty.py": "", "vendor/lib/x.php": "<?php x();", "app.min.js": "x", "bundle.js": `${"x".repeat(3000)}\n`,
    "tests/test_a.py": "x = 1", "notes.txt": "x", "b.py": "x = 1\n",
  });
  process.env.SEMGREP_APP_TOKEN = "private";
  const log = await fakeSemgrep({ results: [hit("build/a.php", 3), hit("build/a.php", 3, "MEDIUM"), hit("build/a.php", 4), hit("b.py", 1, "MEDIUM"), hit("b.py", 1, "LOW", { subcategory: ["audit"], vulnerability_class: ["Other"] }, "z.weak"), hit("b.py", 1, "HIGH", { category: "correctness" })] });
  const out = await scanCode({ path });
  delete process.env.SEMGREP_APP_TOKEN;
  assert.match(out, /^SUSPICIOUS CODE: 2 likely mistake\(s\) and 2 place\(s\) to look at in 2 files/);
  assert.match(out, /Left out: 1 third-party[^\n]*2 generated[^\n]*1 test file/);
  assert.match(out, /🔴 FIX SOON \| SQL Injection \| build\/a\.php:3, 4 \| Bad \\\| thing \| 3: code-sql-[0-9a-f]{8}, 4: code-sql-[0-9a-f]{8}-2 \|/);
  assert.match(out, /🟡 REVIEW \| SQL Injection \(possible\) \| b\.py:1/);
  assert.doesNotMatch(out, /Not checked:/);
  const [run] = await log();
  assert.deepEqual(run!.files, ["b.py", "build/a.php"]);
  for (const flag of ["--metrics=off", "--disable-version-check", "--no-git-ignore", "--time", "--exclude-rule"]) assert.ok(run!.args.includes(flag), flag);
  assert.equal(run!.token, null);
  assert.doesNotMatch(run!.ignore, /build/);
  const until = new Date(Date.now() + 5e9).toISOString().slice(0, 10);
  await assert.rejects(acceptRisk({ path, id: "code-sql", where: "build/a.php", reason: "checked by hand", until }), /not one place/);
  await acceptRisk({ path, id: /code-sql-[0-9a-f]{8}/.exec(out)![0], where: "build/a.php", reason: "checked by hand", until });
  await fakeSemgrep({ results: [hit("build/a.php", 3)] });
  assert.match(await scanCode({ path }), /^CLEAN[^\n]*besides 1 accepted/);
});

test("accepting one place in the code hides neither its twin nor later mistakes in the file", async () => {
  const until = new Date(Date.now() + 5e9).toISOString().slice(0, 10);
  const path = await project({ "a.php": "<?php\nq($a);\n" });
  await fakeSemgrep({ results: [hit("a.php", 2)] });
  await acceptRisk({ path, id: /code-sql-[0-9a-f]{8}/.exec(await scanCode({ path }))![0], where: "a.php", reason: "checked by hand", until });
  // Moved down, copied, and joined by another mistake of the same kind.
  await writeFile(join(path, "a.php"), "<?php\n\n  q($a);\nq($a);\nq($b);\n");
  await fakeSemgrep({ results: [hit("a.php", 3), hit("a.php", 4), hit("a.php", 5)] });
  assert.match(await scanCode({ path }), /^SUSPICIOUS CODE: 2 likely[^\n]*besides 1 accepted[^]*a\.php:4, 5/);
  // An entry from an older version covered the whole file: it stops counting, and says so.
  await writeFile(join(path, ".repoguard.json"), J({ accepted: [{ id: "code-sql", where: "a.php", reason: "checked by hand", until }] }));
  await fakeSemgrep({ results: [hit("a.php", 3)] });
  assert.match(await scanCode({ path }), /^SUSPICIOUS CODE: 1[^]*code-sql covers a kind of mistake/);
});

test("scan_code: thousands of plain links do not hide a mistake", async () => {
  const path = await project({ "a.html": "<p>\n<a href=\"http://a.example\">a</a>\n<a href=\"http://b.example\">b</a>\n" });
  await fakeSemgrep({ results: [hit("a.html", 2, "HIGH", {}, "x.plaintext-http-link"), hit("a.html", 3)] });
  assert.match(await scanCode({ path }), /^SUSPICIOUS CODE: 1 likely[^]*Weak hints: 1/);
});

test("scan_code: weak hints are counted, and listed on request", async () => {
  const path = await project({ "b.py": "x = 1\n" });
  const weak = { ...hit("b.py", 1, "LOW", { subcategory: ["audit"] }), check_id: "z.weak" }; weak.extra.severity = "WARNING";
  await fakeSemgrep({ results: [weak] }, { results: [weak] });
  assert.match(await scanCode({ path }), /^CLEAN[^]*Weak hints: 1/);
  assert.match(await scanCode({ path, weak: true }), /ROUTINE \| SQL Injection \(weak hint\) \| b\.py:1/);
});

test("scan_code: files Semgrep silently gave up on are tried again, and reported when that fails too", async () => {
  const path = await project({ "a.php": "<?php\nq();\n", "b.php": "<?php\nq();\n" });
  const late = { time: { fixpoint_timeouts: [{ error_type: "Fixpoint timeout", location: { path: "a.php" } }] } };
  const log = await fakeSemgrep({ ...late, errors: [{ level: "warn", type: "Timeout", path: "b.php", message: "m" }] }, { results: [hit("a.php", 2)] });
  const found = await scanCode({ path });
  assert.match(found, /^SUSPICIOUS CODE: 1[^]*a\.php:2/);
  assert.doesNotMatch(found, /Not checked/);
  const runs = await log();
  assert.deepEqual(runs[1]!.args.slice(-3), ["--", "./b.php", "./a.php"]);
  assert.equal(runs[1]!.args[runs[1]!.args.indexOf("--jobs") + 1], "1");
  await fakeSemgrep(late, late);
  assert.match(await scanCode({ path }), /^INCOMPLETE[^]*Not checked:[^]*a\.php: partly checked: some code was too complex/);
  await fakeSemgrep(late, "crash");
  assert.match(await scanCode({ path }), /^INCOMPLETE[^]*a\.php: partly checked/);
});

test("scan_code: never clean when something was not read", async () => {
  const path = await project({ "a.py": "x = 1\n", "t.html": "<p>{% x %}</p>", "c.py": "x = 1\n" });
  await fakeSemgrep({ paths: { scanned: ["a.py", "t.html"] }, errors: [{ level: "warn", type: ["PartialParsing", []], path: "t.html" }, { level: "warn", type: ["PartialParsing", []], path: "a.py" }] });
  const out = await scanCode({ path });
  assert.match(out, /^INCOMPLETE[^]*Read partly: 1 template[^]*c\.py: not read by Semgrep/);
  assert.match(out, /a\.py: partly checked/);
  process.env.REPOGUARD_SEMGREP = "/nonexistent/semgrep";
  await assert.rejects(scanCode({ path }), /Semgrep failed/);
  await fakeSemgrep("config error");
  await assert.rejects(scanCode({ path }), /Semgrep failed/);
  await fakeSemgrep({ errors: [{ level: "error", message: "could not download rules" }] });
  await assert.rejects(scanCode({ path }), /could not download rules/);
});

test("full_check carries code findings, and says so when the code check failed", async () => {
  const path = await project({ "a.php": "<?php\nq();\nq();\n" });
  await fakeSemgrep({ results: [hit("a.php", 2), hit("a.php", 3, "MEDIUM")] });
  const out = await fullCheck({ path });
  assert.match(out, /^ACTION NEEDED: 1 urgent[^]*🔴 \| Your own code[^]*SQL Injection in a\.php:2[^]*Possible SQL Injection: a\.php:3/);
  await fakeSemgrep("broken");
  assert.match(await fullCheck({ path }), /^INCOMPLETE[^\n]*your own code[^]*CHECK FAILED/);
});
