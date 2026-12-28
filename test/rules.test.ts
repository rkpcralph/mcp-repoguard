import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { findProgram } from "../src/programs.ts";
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
