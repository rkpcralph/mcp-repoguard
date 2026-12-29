import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { scanSource } from "../src/code.ts";
import { inlineScripts } from "../src/inline.ts";
import { includesUnknown } from "../src/php.ts";
import { findProgram } from "../src/programs.ts";

test("scripts in a page keep their lines and columns, and lose the PHP", () => {
  const page = `<p>é</p>\n<script>\n  var a = <?= json_encode($x) ?>;\n  <?php if ($y): ?>b();<?php endif ?>\n</script>\n<script type="application/json">{"a":1}</script><script src="x.js"></script>\n<script type="module">c();</script>`;
  const out = inlineScripts(page)!;
  const lines = out.split("\n"), from = page.split("\n");
  assert.equal(lines[2]!.replace(/\s+/g, " "), " var a = 0 ;");
  assert.equal(lines[3]!.indexOf("b();"), from[3]!.indexOf("b();"));
  assert.equal(lines[6]!.indexOf("c();"), from[6]!.indexOf("c();"));
  assert.doesNotMatch(out, /json|endif|"a":1/);
  assert.equal(inlineScripts('<script src="x.js"></script><p>x</p>'), undefined);
  assert.equal(inlineScripts("<script>never closed"), undefined);
  assert.match(inlineScripts('$h = "<script type=\\"text/javascript\\">f(\\"a\\");</script>";')!, /f\( "a "\);/);
});

test("a variable that a file includes without filling it", () => {
  assert.deepEqual(includesUnknown("<?php if (isset($file)) include($file); require_once $page;"), ["file", "page"]);
  assert.deepEqual(includesUnknown("<?php $file = 'a.php'; include($file); foreach ($l as $x) { include $x; } function f($y) { require $y; }"), []);
});

const PROJECT: Record<string, string> = {
  "pick.php": "<?php\n$file = $_GET['page'];\n$fixed = 'a.php';\n",
  "show.php": "<?php\nrequire 'pick.php';\ninclude($file); // BAD\ninclude($fixed); // OK\n",
  "keep.php": "<?php\n$_SESSION['who'] = $_POST['who'];\n$_SESSION['nr'] = (int) $_POST['nr'];\n",
  "use.php": `<?php
$a = $_SESSION['who'];
$q = "SELECT * FROM t WHERE a = '$a'"; // BAD
$n = $_SESSION['nr'];
$r = "SELECT * FROM t WHERE a = $n"; // OK
$l = $_SESSION['lang'];
$s = "SELECT * FROM t WHERE a = '$l'"; // OK
`,
  "book.php": `<?php
function book($db) { $out = ''; $res = mysqli_query($db, 'SELECT * FROM book');
while ($row = mysqli_fetch_assoc($res)) {
$name = $row['name'];
$out .= "<li>{$name}</li>"; // BAD
$out .= '<li>' . htmlspecialchars($row['name']) . '</li>'; // OK
$out .= "<li>{$row['id']} {$row['total']}</li>"; // OK
} return $out; }
foreach ($pdo->query('SELECT 1')->fetchAll() as $p) { echo $p['title']; } // BAD
`,
  "cookie.php": `<?php
setcookie("session_id", time()); // BAD
$c = $_SESSION['last']++; setcookie("token", md5($c)); // BAD
setcookie("session_id", bin2hex(random_bytes(32))); // OK
setcookie("last_visit", time()); // OK
if ($password == "Welcome1") { login(); } // BAD
if ($password == "") { fail(); } // OK
$e = openssl_encrypt($d, 'aes-128-ecb', $k); // BAD
$e = openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag); // OK
`,
  "key.php": `<?php
define ("KEY", "rainbowclimbinghigh"); // BAD
define ("KEYBOARD", "azerty-belgium"); // OK
function enc($t, $iv) { return openssl_encrypt($t, "aes-256-cbc", KEY, 0, $iv); }
`,
  "page.html": `<p>x</p>
<script>
var lang = document.location.href.substring(5);
document.write("<option>" + lang + "</option>"); // BAD
document.getElementById("a").textContent = lang; // OK
</script>
`,
  "deep/view.php": `<?php require 'x.php'; ?>
<script>
  var max = <?= (int) $max ?>;
  document.getElementById("a").innerHTML = location.hash; // BAD
</script>
`,
};

test("mistakes that cross files, come from the database or sit in a script in a page", { skip: findProgram("semgrep") ? false : "Semgrep is not installed" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "rg-across-"));
  process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-"));
  delete process.env.REPOGUARD_SEMGREP;
  for (const [f, text] of Object.entries(PROJECT)) { await mkdir(dirname(join(dir, f)), { recursive: true }); await writeFile(join(dir, f), text); }
  const r = await scanSource(dir, () => false);
  if (typeof r === "string") throw new Error(r);
  const seen = new Set(r.issues.filter((i) => i.sure !== "hint").map((i) => `${i.file}:${i.line}`)), missed: string[] = [], wrong: string[] = [];
  for (const [f, text] of Object.entries(PROJECT)) text.split("\n").forEach((line, i) => {
    if (/BAD$/.test(line) && !seen.has(`${f}:${i + 1}`)) missed.push(`${f}:${i + 1} ${line}`);
    if (/OK$/.test(line) && seen.has(`${f}:${i + 1}`)) wrong.push(`${f}:${i + 1} ${line}`);
  });
  assert.deepEqual({ missed, wrong, gaps: r.gaps }, { missed: [], wrong: [], gaps: [] });
  assert.equal(r.files, Object.keys(PROJECT).length);
});
