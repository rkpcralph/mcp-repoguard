import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { findProgram } from "../src/programs.ts";
import { cannotMatch, scanSource } from "../src/code.ts";
import { shortPassers } from "../src/php.ts";
import { ownRules, REPLACED } from "../src/rules.ts";

// The own rules, tried with the real Semgrep. Every line stands on its own: the first list must be reported, the second may only be a weak hint.
const MISTAKES = String.raw`
echo $_GET["a"];
echo "<b>" . trim($_GET["a"]) . "</b>";
$x = $_POST["n"] ?? ""; echo "Hi $x";
echo strtoupper(substr($_GET["q"], 0, 50));
print("v=" . $_REQUEST["v"]);
echo str_replace("a", "b", $_GET["r"]);
echo sprintf("<p>%s</p>", $_COOKIE["c"]);
foreach ($_GET["l"] as $i) { echo "<li>" . $i; }
echo implode(",", array_map("trim", explode(",", $_GET["t"])));
echo json_encode($_GET["j"]);
$p = ["n" => $_GET["n"]]; echo $p["n"];
echo mb_substr($_GET["m"], 0, 9);
die("Error: " . $_GET["e"]);
unlink("up/" . $_GET["f"]);
readfile(trim($_POST["f"]));
$fn = $_SERVER["HTTP_X_FILE"]; file_put_contents($fn, "x");
copy("a", "b/" . $_GET["to"]);
$h = fopen(str_replace("..", "", $_COOKIE["f"]), "r");
$app->get("/", function () { echo $_GET["z"]; });
route("/x", function () { unlink($_GET["z"]); });
Route::get("/y", fn() => print($_GET["z"]));
if (check(readfile($_GET["z"]))) { $q = 1; }
$m = "Hello " . $_GET["n"]; echo $m;
$m2 = "<b>" . strtolower($_GET["n"]) . "</b>"; $m2 .= "!"; echo $m2;
$d = "x/" . trim($_GET["d"]) . "/y"; mkdir($d);
echo \trim($_GET["ns"]);
echo "a{$_GET['q']}b";
$o = new Page(); $o->t = $_GET["t"]; echo $o->t;
$w = $_GET["w"] ?: "x"; echo $w;
$k = $_GET["k"]; $n = $map[$k]; echo $k;
$row = $_GET["row"]; echo $row["x"][$k2];
$z = $_POST["f"]; if (isset($seen[$z])) { exit; } unlink($z);
echo $labels[$_GET["a"]] ?? $_GET["a"];
`.trim().split("\n");
const HARMLESS = String.raw`
$p = load_person($_GET["k"]);
echo "<p>" . $p["count"];
echo my_format($_GET["x"]);
echo $db->find($_GET["id"])["name"];
echo json_encode($_GET["j"], JSON_HEX_TAG | JSON_HEX_AMP);
echo show_date($p["ts"], true);
$b = "d/rate-" . substr(hash("sha256", $_SERVER["REMOTE_ADDR"]), 0, 24); file_put_contents($b, "1");
readfile("d/" . basename($_GET["f"]));
file_get_contents($_SERVER["DOCUMENT_ROOT"] . "/x");
unlink(path_of($_GET["id"]));
file_put_contents("fixed.txt", $_GET["body"]);
unlink(\App\path_of($_GET["id"])); echo \App\fmt($_GET["id"]);
echo $_SESSION["print"][$_GET["t"]];
$key = $_GET["t"]; echo $labels[$key];
readfile($files[$_GET["id"]]);
`.trim().split("\n");

const semgrep = findProgram("semgrep");
test("own rules: visitor text is reported, what the project's own code returns is only a hint", { skip: semgrep ? false : "Semgrep is not installed" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "rg-rules-"));
  await writeFile(join(dir, "rules.json"), ownRules([]));
  await writeFile(join(dir, "bad.php"), ["<?php", ...MISTAKES].join("\n"));
  await writeFile(join(dir, "ok.php"), ["<?php", ...HARMLESS].join("\n"));
  const { stdout } = await promisify(execFile)(semgrep!, ["scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--quiet", "--json", "--config", "rules.json", "bad.php", "ok.php"], { cwd: dir, maxBuffer: 1e8 });
  const out = JSON.parse(stdout);
  assert.deepEqual(out.errors, []);
  const lines = (file: string, rule: RegExp) => new Set(out.results.filter((r: any) => r.path === file && rule.test(r.check_id)).map((r: any) => r.start.line - 2));
  const reported = lines("bad.php", /(echo|file-name)-from-request$/);
  assert.deepEqual(MISTAKES.filter((_, i) => !reported.has(i)), []);
  const wrong = lines("ok.php", /(echo|file-name)-from-request$/);
  assert.deepEqual(HARMLESS.filter((_, i) => wrong.has(i)), []);
  // Still counted, so nothing disappears without a trace.
  assert.ok(lines("ok.php", /after-own-function$/).size >= 8);
});

test("the registry rules that the own rules replace are left out", () => {
  for (const name of ["echoed-request", "printed-request", "tainted-filename"]) assert.ok(REPLACED.some((r) => r.endsWith(`.${name}`)), name);
});

const FRAMEWORK_MISTAKES = String.raw`
use Illuminate\Http\Request;
echo $request->input("a");
echo $request->query->get("a");
echo filter_input(INPUT_GET, "a");
echo file_get_contents("php://input");
echo $this->request->getGet("a");
unlink($request->input("f"));
echo $this->input->post("x");
echo "x" . request("name");
echo request()->input("name");
echo Request::input("x");
echo $request->name;
echo $_SERVER["PHP_SELF"];
$r = new Response("<h1>" . $request->query->get("n") . "</h1>");
function c($request) { return response("Hi " . $request->input("n")); }
$response->getBody()->write("Hi " . $request->getQueryParams()["n"]);
DB::select("select * from t where id=" . $request->input("id"));
User::whereRaw("a = " . $request->id)->get();
$pdo->query("SELECT 1 FROM t WHERE a=" . $request->get("b"));
exec("ls " . $request->input("d"));
include($request->input("p"));
$x = trim(Yii::$app->request->get("x")); echo $x;
$z = $request->getParsedBody(); echo $z["name"];
`.trim().split("\n");
const FRAMEWORK_HARMLESS = String.raw`
use Illuminate\Http\Request;
echo filter_input(INPUT_GET, "a", FILTER_VALIDATE_INT);
echo e($request->input("a"));
echo $request->integer("a");
$u = User::find($request->input("id")); echo $u->name;
DB::select("select * from t where id=?", [$request->input("id")]);
User::where("a", $request->id)->get();
$s = $pdo->prepare("SELECT 1 FROM t WHERE a=?"); $s->execute([$request->get("b")]);
exec("ls " . escapeshellarg($request->input("d")));
$request->validate(["a" => "required"]);
function k($request) { return response()->json($request->all()); }
return response()->json($request->all());
echo $client->get("https://x/" . $_GET["a"]);
function j($request) { return new JsonResponse($request->request->all()); }
return new JsonResponse($request->request->all());
`.trim().split("\n");

/** Runs the own rules on these files and returns the lines each rule reports. */
async function reported(files: Record<string, string[]>) {
  const dir = await mkdtemp(join(tmpdir(), "rg-rules-"));
  await writeFile(join(dir, "rules.json"), ownRules([]));
  for (const [f, lines] of Object.entries(files)) await writeFile(join(dir, f), lines.join("\n"));
  const { stdout } = await promisify(execFile)(semgrep!, ["scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--quiet", "--json", "--config", "rules.json", ...Object.keys(files)], { cwd: dir, maxBuffer: 1e8 });
  const out = JSON.parse(stdout);
  assert.deepEqual(out.errors, []);
  return (file: string) => new Set<number>(out.results.filter((r: any) => r.path === file && /-request$/.test(r.check_id)).map((r: any) => r.start.line - (file.endsWith(".blade.php") ? 1 : 2)));
}
test("own rules: input through PHP frameworks", { skip: semgrep ? false : "Semgrep is not installed" }, async () => {
  const lines = await reported({ "bad.php": ["<?php", ...FRAMEWORK_MISTAKES], "ok.php": ["<?php", ...FRAMEWORK_HARMLESS], "v.blade.php": ['<p>{!! $request->input("a") !!}</p>', '<p>{!! e(request("a")) !!} {{ request("a") }}</p>'] });
  const bad = lines("bad.php"), ok = lines("ok.php");
  // The first line only says which framework it is.
  assert.deepEqual(FRAMEWORK_MISTAKES.filter((_, i) => i > 0 && !bad.has(i)), []);
  assert.deepEqual(FRAMEWORK_HARMLESS.filter((_, i) => ok.has(i)), []);
  assert.deepEqual([...lines("v.blade.php")], [0]);
});

test("a function of the project that hands its input back does not hide a mistake", { skip: semgrep ? false : "Semgrep is not installed" }, async () => {
  const code = String.raw`<?php
function same($s) { return $s; }
function looked($k) { global $m; return $m[$k]; }
function person($id) { $db = db(); return $db->find($id); }
class A { function tidy($x) { return str_replace("a", "b", $x); } function pathy($x) { return basename($x); } }
$f = fn($x) => trim($x);
$h = fn($x) => count($x);
echo same($_GET["a"]);
echo $a->tidy($_GET["a"]);
echo $f($_GET["a"]);
unlink(same($_GET["f"]));
echo looked($_GET["k"]);
echo person($_GET["id"]);
echo $h($_GET["k"]);
unlink($a->pathy($_GET["f"]));
echo $a->pathy($_GET["f"]);`;
  const dir = await mkdtemp(join(tmpdir(), "rg-pass-"));
  await writeFile(join(dir, "a.php"), code);
  delete process.env.REPOGUARD_SEMGREP;
  const r = await scanSource(dir, () => false);
  if (typeof r === "string") throw new Error(r);
  const lines = (sure: string) => r.issues.filter((i) => i.sure === sure && !/-use$/.test(i.rule)).map((i) => i.line);
  assert.deepEqual(lines("possible"), [8, 9, 10, 11, 16]);
  assert.deepEqual(lines("hint"), [12, 13, 14, 15]);
});

test("short functions in a variable that hand their input back", () => {
  assert.deepEqual(shortPassers("<?php $f = fn($x) => trim($x); $g = fn(string $a, $b = 1): string => $b; $h = fn($x) => count($x); $i = fn($x) => $y; $J = fn($x) => $x;"), ["$f", "$g"]);
});

test("running out of time on a rule about a module that is not loaded misses nothing", () => {
  const pg = "javascript.lang.security.audit.sqli.node-postgres-sqli.node-postgres-sqli";
  assert.equal(cannotMatch(pg, 'const t = "pg";'), true);
  for (const s of ["const { Client } = require('pg')", 'import pg from "pg"', "await import('pg')"]) assert.equal(cannotMatch(pg, s), false, s);
  assert.equal(cannotMatch("a.path-join-resolve-traversal", 'import { join } from "node:path"'), false);
  assert.equal(cannotMatch("a.unknown-rule", ""), false);
});
