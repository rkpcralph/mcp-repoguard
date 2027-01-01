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

const CS_MISTAKES = String.raw`
public IActionResult A(string name) { var c = new SqlCommand("select * from u where n='" + name + "'", con); return Ok(c.ExecuteReader()); }
public IActionResult B(string name) { return Ok(db.Users.FromSqlRaw("select * from u where n='" + name + "'")); }
public IActionResult C(string name) { return Ok(db.Database.ExecuteSqlRaw($"delete from u where n='{name}'")); }
public IActionResult D(string name) { var c = con.CreateCommand(); c.CommandText = $"select * from u where n='{name}'"; return Ok(c.ExecuteReader()); }
public IActionResult E(string host) { return Ok(Process.Start("cmd", "/c ping " + host)); }
public IActionResult F(string file) { return File(System.IO.File.ReadAllBytes("/data/" + file), "a/b"); }
public IActionResult G(string file) { return PhysicalFile(Path.Combine("/data", file), "a/b"); }
public IActionResult H(string url) { return Redirect(url); }
public async System.Threading.Tasks.Task<IActionResult> I(string url) { return Ok(await http.GetStringAsync(url)); }
public IActionResult J(string n) { return Content("<b>" + n + "</b>", "text/html"); }
public IActionResult K() { var n = Request.Query["n"]; return Content($"<b>{n}</b>", "text/html"); }
public IActionResult L(string name) { return Ok(con.Query("select * from u where n='" + name + "'")); }
public IActionResult M([FromBody] string b) { var f = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter(); return Ok(f.Deserialize(new MemoryStream(Convert.FromBase64String(b)))); }
public IActionResult N(Microsoft.AspNetCore.Http.IFormFile f) { using var s = System.IO.File.Create("/up/" + f.FileName); f.CopyTo(s); return Ok(); }
`.trim().split("\n");
const CS_ALONE = String.raw`
app.MapGet("/a", (string name) => Results.Content($"<b>{name}</b>", "text/html"));
app.MapGet("/b", async (string name, AppDb db) => { return await db.Users.FromSqlRaw("select * from u where n='" + name + "'").ToListAsync(); });
app.MapPost("/c", (string file) => System.IO.File.Delete("/d/" + file));
public class P : PageModel { public void OnGet(string f) { System.IO.File.ReadAllText(Path.Combine("/d", f)); } }
[ApiController] public class Orders : ControllerBase { public object X([FromQuery] string q) => con.QueryAsync<Order>($"select * from o where n='{q}'"); }
public class QController : BaseController { public IActionResult Y(SearchModel m) { var sql = "select * from o where n='" + m.Name.Trim() + "'"; return Ok(conn.QueryFirst<Order>(sql)); } }
public class RController : Controller { public IActionResult Z(string a) { var p = new ProcessStartInfo("sh") { Arguments = a }; Process.Start(p); return Ok(); } }
public class SController : Controller { public IActionResult W() { return Redirect(Request.Query["u"]); } }
public class TController : Controller { public IActionResult V(string t) { ViewBag.X = new HtmlString(t); var s = String.Format("select * from x where a='{0}'", t); return Ok(new SqlCommand(s, con).ExecuteReader()); } }
`.trim().split("\n");
const CS_HARMLESS = String.raw`
public IActionResult A(int id) { return Ok(db.Users.FromSqlRaw("select * from u where n=" + id)); }
public IActionResult B(string name) { return Ok(db.Users.FromSqlRaw("select * from u where n={0}", name)); }
public IActionResult C(string name) { return Ok(db.Users.FromSqlInterpolated($"select * from u where n={name}")); }
public IActionResult D(string name) { var c = new SqlCommand("select * from u where n=@n", con); c.Parameters.AddWithValue("@n", name); return Ok(c.ExecuteReader()); }
public IActionResult E(string file) { return PhysicalFile(Path.Combine("/data", Path.GetFileName(file)), "a/b"); }
public IActionResult F(string url) { if (Url.IsLocalUrl(url)) { return Redirect(url); } return Ok(); }
public IActionResult G(string url) { return LocalRedirect(url); }
public IActionResult H(string n) { return Content(n); }
public IActionResult I(string n) { return Content("<b>" + HtmlEncoder.Default.Encode(n) + "</b>", "text/html"); }
public async Task<IActionResult> J(string id) { return Ok(await http.GetStringAsync("https://api.example.com/x/" + id)); }
public async Task<IActionResult> K(string id) { return Ok(await http.GetStringAsync($"https://api.example.com/x/{id}")); }
public IActionResult L(string id) { var u = repo.Load(id); return PhysicalFile(u.Path, "a/b"); }
public IActionResult M(string n) { return Ok(con.Query("select * from u where n=@n", new { n })); }
public IActionResult N(string n) { if (!AllowedFiles.Contains(n)) { return NotFound(); } return PhysicalFile("/d/" + n, "a/b"); }
public IActionResult O(string id) { return Redirect("/orders/" + id); }
public IActionResult P(string id) { return Redirect($"/orders/{id}"); }
private IActionResult Q(string id) { return PhysicalFile(id, "a/b"); }
public IActionResult R(string id) { return RedirectToAction("X", new { id }); }
public IActionResult S(string sort) { var s = int.Parse(sort); return Ok(db.Users.FromSqlRaw("select " + s)); }
`.trim().split("\n");
const JAVA_MISTAKES = String.raw`
@GetMapping("/j") public Object j(@RequestParam String url) { return rest.getForObject(url, String.class); }
@GetMapping(value="/m", produces="text/html") public String m(@RequestParam String n) { return "<b>" + n + "</b>"; }
`.trim().split("\n");
const JAVA_HARMLESS = String.raw`
@GetMapping("/a") public Object a(@RequestParam String id) { return rest.getForObject("https://api.example.com/x/{id}", String.class, id); }
@GetMapping("/b") public Object b(@RequestParam String id) { return rest.getForObject("https://api.example.com/x/" + id, String.class); }
@GetMapping(value="/c", produces="text/html") public String c(@RequestParam String n) { return "<b>" + HtmlUtils.htmlEscape(n) + "</b>"; }
@GetMapping(value="/d", produces="application/json") public String d(@RequestParam String n) { return n; }
@GetMapping("/e") public Object e(@RequestParam Long id) { return rest.getForObject(base + id, String.class); }
@GetMapping("/f") public Object f(@RequestParam String id) { map.put(id, 1); return cache.exchange(id); }
`.trim().split("\n");
test("own rules: C# and what the registry misses in Java", { skip: semgrep ? false : "Semgrep is not installed" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "rg-rules-")), files: Record<string, string[]> = {
    "bad.cs": ["public class BadController : Controller {", ...CS_MISTAKES, "}"], "alone.cs": ["", ...CS_ALONE], "ok.cs": ["public class OkController : Controller {", ...CS_HARMLESS, "}"],
    "Bad.java": ["class Bad { RestTemplate rest;", ...JAVA_MISTAKES, "}"], "Ok.java": ["class Ok { RestTemplate rest;", ...JAVA_HARMLESS, "}"],
  };
  await writeFile(join(dir, "rules.json"), ownRules([]));
  for (const [f, lines] of Object.entries(files)) await writeFile(join(dir, f), lines.join("\n"));
  const { stdout } = await promisify(execFile)(semgrep!, ["scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--quiet", "--json", "--config", "rules.json", ...Object.keys(files)], { cwd: dir, maxBuffer: 1e8 }), out = JSON.parse(stdout);
  assert.deepEqual(out.errors, []);
  const lines = (file: string) => new Set(out.results.filter((r: any) => r.path === file).map((r: any) => r.start.line - 2));
  const missed = (file: string, list: string[]) => list.filter((_, i) => !lines(file).has(i)), wrong = (file: string, list: string[]) => list.filter((_, i) => lines(file).has(i));
  assert.deepEqual([...missed("bad.cs", CS_MISTAKES), ...missed("alone.cs", CS_ALONE), ...missed("Bad.java", JAVA_MISTAKES)], []);
  assert.deepEqual([...wrong("ok.cs", CS_HARMLESS), ...wrong("Ok.java", JAVA_HARMLESS)], []);
});
const RS_MISTAKES = String.raw`
#[get("/x?<name>")] async fn a1(name: &str, db: &State<Db>) -> Html<String> { RawHtml(format!("<b>{}</b>", name)) }
async fn a2(State(pool): State<PgPool>, Path(name): Path<String>) -> Result<String, E> { let sql = format!("select * from u where n='{}'", name); sqlx::query(&sql).fetch_all(&pool).await?; Ok("".into()) }
async fn a3(Json(body): Json<Login>) -> impl IntoResponse { Redirect::to(&body.next) }
async fn a4(Path(p): Path<String>) -> impl IntoResponse { tokio::fs::read_to_string(PathBuf::from("/data").join(p)).await.unwrap() }
async fn a5(Query(q): Query<Q>, State(s): State<App>) -> impl IntoResponse { s.http_client.get(q.url).send().await.unwrap(); }
async fn a6(req: HttpRequest) -> HttpResponse { let n = req.match_info().get("n").unwrap(); Command::new("bash").args(["-c", n]).spawn(); HttpResponse::Ok().finish() }
async fn a7(Form(f): Form<Q>) -> String { let c = Command::new(f.program).output(); String::new() }
async fn a8(q: web::Query<Q>, client: web::Data<Client>) -> HttpResponse { client.query_one(&format!("select * from u where n='{}'", q.name), &[]).await; HttpResponse::Ok().finish() }
async fn a9(q: web::Query<Q>) -> HttpResponse { let u = format!("https://{}/x", q.host); reqwest::get(u).await; HttpResponse::Ok().finish() }
pub async fn b1(q: web::Query<Q>) -> HttpResponse { sqlx::query_as::<_, User>(&format!("select * from u order by {}", q.sort)).fetch_all(&db).await; HttpResponse::Ok().finish() }
`.trim().split("\n");
const RS_HARMLESS = String.raw`
async fn a(Path(id): Path<i64>, State(db): State<Pool>) -> String { sqlx::query(&format!("select {}", id)).fetch_all(&db).await; String::new() }
async fn b(Query(q): Query<Q>, State(db): State<Pool>) -> String { sqlx::query("select * from u where n=$1").bind(q.name).fetch_all(&db).await; String::new() }
async fn c(Query(q): Query<Q>, State(db): State<Pool>) -> String { sqlx::query!("select * from u where n=$1", q.name).fetch_all(&db).await; String::new() }
async fn d(Query(q): Query<Q>) -> String { Command::new("git").arg(q.name).output(); String::new() }
async fn e(Query(q): Query<Q>) -> Html<String> { Html(format!("<b>{}</b>", html_escape::encode_text(&q.name))) }
async fn f(Path(p): Path<String>) -> String { let n = std::path::Path::new(&p).file_name().unwrap(); std::fs::read_to_string(n).unwrap() }
async fn g(Path(id): Path<String>) -> Redirect { Redirect::to(&format!("/orders/{}", id)) }
async fn h(Path(id): Path<String>) -> String { reqwest::get(format!("https://api.example.com/x/{}", id)).await; String::new() }
async fn i(Query(q): Query<Q>, State(s): State<App>) -> String { let u = s.load_user(&q.name).await; std::fs::read_to_string(u.path).unwrap() }
async fn j(Query(q): Query<Q>) -> Html<String> { Html(Page { name: q.name }.render().unwrap()) }
async fn k(Query(q): Query<Q>) -> String { let n: i32 = q.n.parse().unwrap(); std::fs::read_to_string(format!("/d/{}", q.n.len())).unwrap() }
async fn l(Query(q): Query<Q>, map: Extension<Map>) -> String { map.get(&q.name).unwrap().to_string() }
fn m(path: &str) -> String { std::fs::read_to_string(path).unwrap() }
async fn n(Query(q): Query<Q>) -> Result<Redirect, E> { if !is_safe_url(&q.next) { return Err(E); } Ok(Redirect::to(&q.next)) }
`.trim().split("\n");
const C_MISTAKES = String.raw`
void a(MYSQL *c, char *n) { char q[300]; snprintf(q, 300, "select * from u where n='%s'", n); mysql_query(c, q); }
void b(char *n) { char q[300] = "ping "; strcat(q, n); system(q); }
void c1(void) { char q[300]; fgets(q, 300, stdin); system(q); }
void d(int s) { char q[300]; recv(s, q, 300, 0); FILE *f = popen(q, "r"); }
void e(char *m) { syslog(LOG_ERR, m); }
void f(char *m) { char b[9]; sprintf(b, "%-5s", m); use(b); }
`.trim().split("\n");
const C_HARMLESS = String.raw`
void a(char *m) { printf(FMT, m); printf("%s", m); printf(_("hello")); printf(FMT); }
void b(void) { system("clear"); }
void c1(char *m) { char b[20]; snprintf(b, sizeof(b), "%s", m); sprintf(b, "%d", 5); }
void d(sqlite3 *db) { sqlite3_exec(db, "create table x(a)", 0, 0, 0); }
void e(char *m, int n) { char b[10]; if (n > 10) { return; } memcpy(b, m, n); use(b); }
void f(char *m) { char b[10]; memcpy(b, m, sizeof(b)); use(b); }
void g(char *m, int n) { char b[10]; if (n > (int)sizeof(b)) return; memcpy(b, m, n); use(b); }
void h(CURL *c) { curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L); curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L); }
void i(sqlite3 *db, char *n) { sqlite3_prepare_v2(db, "select * from u where n=?", -1, &s, 0); sqlite3_bind_text(s, 1, n, -1, 0); }
`.trim().split("\n");
const CPP_MISTAKES = String.raw`
void a(sqlite3 *db, const std::string &n) { std::string q = "delete from u where n='" + n + "'"; sqlite3_prepare_v2(db, q.c_str(), -1, &s, 0); }
void b(const std::string &n) { std::string c = "ls "; c += n; std::system(c.c_str()); }
void c() { std::string n; std::cin >> n; std::system(n.c_str()); }
void d() { A *p = new A(); delete p; p->run(); }
void e() { A *p = new A(); delete p; delete p; }
void f(char *o, char *m) { char b[9]; strcat(b, m); }
void g() { SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr); }
`.trim().split("\n");
const CPP_HARMLESS = String.raw`
void a() { int *p = new int[3]; delete[] p; }
void b() { A *p = new A(); delete p; p = new A(); p->run(); delete p; }
void c(char *b) { strcpy(b, "fixed"); }
void d(const std::string &n) { std::string s = "hello " + n; std::cout << s; }
void e(sqlite3 *db) { std::string q = "select 1"; sqlite3_exec(db, q.c_str(), 0, 0, 0); }
void f(A *p, bool x) { if (x) { delete p; return; } p->run(); delete p; }
void g(int k) { A *p = make(); switch (k) { case 1: delete p; break; case 2: delete p; break; } }
A::~A() { delete a; delete b; }
`.trim().split("\n");
test("own rules: Rust, C and C++", { skip: semgrep ? false : "Semgrep is not installed" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "rg-rules-")), bad: Record<string, string[]> = { "bad.rs": RS_MISTAKES, "bad.c": C_MISTAKES, "bad.cpp": CPP_MISTAKES }, ok: Record<string, string[]> = { "ok.rs": RS_HARMLESS, "ok.c": C_HARMLESS, "ok.cpp": CPP_HARMLESS };
  await writeFile(join(dir, "rules.json"), ownRules([]));
  for (const [f, lines] of Object.entries({ ...bad, ...ok })) await writeFile(join(dir, f), [f.endsWith(".rs") ? "use a::b;" : '#define FMT "%s\\n"', ...lines].join("\n"));
  const { stdout } = await promisify(execFile)(semgrep!, ["scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--quiet", "--json", "--config", "rules.json", ...Object.keys({ ...bad, ...ok })], { cwd: dir, maxBuffer: 1e8 }), out = JSON.parse(stdout);
  assert.deepEqual(out.errors, []);
  // A weak hint is not reported as a mistake.
  const lines = (file: string, hints: boolean) => new Set(out.results.filter((r: any) => r.path === file && (hints || r.extra.metadata.confidence !== "LOW")).map((r: any) => r.start.line - 2));
  assert.deepEqual(Object.entries(bad).flatMap(([f, list]) => list.filter((_, i) => !lines(f, true).has(i))), []);
  assert.deepEqual(Object.entries(ok).flatMap(([f, list]) => list.filter((_, i) => lines(f, false).has(i))), []);
});
const GO_MISTAKES = String.raw`
func a1(w http.ResponseWriter, r *http.Request) { n := r.URL.Query().Get("n"); db.Query("select * from u where n='" + n + "'") }
func a2(w http.ResponseWriter, r *http.Request) { q := fmt.Sprintf("select * from u where n='%s'", r.FormValue("n")); db.Exec(q) }
func a3(c *gin.Context) { n := c.Query("n"); db.Query("select * from u where n='" + n + "'") }
func a4(c *gin.Context) { exec.Command("sh", "-c", "ping " + c.Param("h")).Run() }
func a5(w http.ResponseWriter, r *http.Request) { exec.Command("bash", "-c", r.FormValue("n")).Run() }
func a6(w http.ResponseWriter, r *http.Request) { os.ReadFile("/data/" + r.FormValue("n")) }
func a7(c *gin.Context) { os.Open("/data/" + c.Query("n")) }
func a8(w http.ResponseWriter, r *http.Request) { http.Get(r.FormValue("u")) }
func a9(c *gin.Context) { http.Get("https://" + c.Query("h") + "/x") }
func b1(c *gin.Context) { var b Body; c.ShouldBindJSON(&b); db.Query("select * from u where n='" + b.Name + "'") }
func b2(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.FormValue("next"), 302) }
func c1(c *gin.Context) { db.Where("n = '" + c.Query("n") + "'").Find(&x) }
`.trim().split("\n");
const GO_HARMLESS = String.raw`
func c2(c *gin.Context) { db.Where("n = ?", c.Query("n")).Find(&x) }
func c3(c *gin.Context) { var b In; c.Bind(&b); db.Where(&b).Find(&x) }
func c4(c *gin.Context) { db.Query("select * from u where n=$1", c.Query("n")) }
func c5(c *gin.Context) { db.QueryContext(c, "select * from u where n=$1", c.Query("n")) }
func c6(c *gin.Context) { os.Open("/d/" + filepath.Base(c.Query("n"))) }
func c7(c *gin.Context) { http.Get("https://api.example.com/x/" + c.Query("n")) }
func c8(c *gin.Context) { http.Get(fmt.Sprintf("https://api.example.com/x/%s", c.Query("n"))) }
func c9(c *gin.Context) { id, _ := strconv.Atoi(c.Query("n")); db.Query(fmt.Sprintf("select %d", id)) }
func d1(c *gin.Context) { u := repo.Load(c.Query("n")); os.Open(u.Path) }
func d2(c *gin.Context) { if !isSafeURL(c.Query("n")) { return }; n := c.Query("n"); if !isAllowedHost(n) { return }; http.Get(n) }
func d3(c *gin.Context) { exec.Command("git", "log", c.Query("n")).Run() }
func d4(c *gin.Context) { q := allowedSorts[c.Query("s")]; db.Order(q).Find(&x) }
`.trim().split("\n");
const JAVA_MORE = String.raw`
@GetMapping("/1") public Object a1(@RequestParam String n) { return jdbc.queryForList("select * from u where n='" + n + "'"); }
@GetMapping("/2") public Object a2(@RequestParam String n) { StringBuilder s = new StringBuilder("select "); s.append(n); return em.createNativeQuery(s.toString()).getResultList(); }
@GetMapping("/4") public Object a4(@QueryParam("n") String n) throws Exception { return Files.readString(Paths.get("/data/" + n)); }
@PostMapping("/5") public Object a5(@RequestBody Dto d) { return jdbc.queryForList("select * from u where n='" + d.getName() + "'"); }
protected void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception { new URL(req.getParameter("u")).openStream(); }
`.trim().split("\n");
const JAVA_FINE = String.raw`
@GetMapping("/1") public Object a1(@RequestParam String n) { return jdbc.queryForList("select * from u where n=?", n); }
@GetMapping("/2") public Object a2(@RequestParam Long n) { return jdbc.queryForList("select * from u where n=" + n); }
@GetMapping("/3") public Object a3(@RequestParam String n) throws Exception { return new ProcessBuilder("git", "log", n).start(); }
@GetMapping("/4") public Object a4(@RequestParam String n) throws Exception { return new File("/data", FilenameUtils.getName(n)); }
@GetMapping("/5") public Object a5(@RequestParam String n) { User u = users.load(n); return new File(u.getPath()); }
@GetMapping("/6") public Object a6(@RequestParam String n) { if (!ALLOWED.contains(n)) { return null; } return jdbc.queryForList("select * from u order by " + n); }
`.trim().split("\n");
test("own rules: Go, and database commands, files and addresses in Java", { skip: semgrep ? false : "Semgrep is not installed" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "rg-rules-")), files: Record<string, string[]> = { "bad.go": ["package main", ...GO_MISTAKES], "ok.go": ["package main", ...GO_HARMLESS], "Bad.java": ["class Bad {", ...JAVA_MORE, "}"], "Ok.java": ["class Ok {", ...JAVA_FINE, "}"] };
  await writeFile(join(dir, "rules.json"), ownRules([]));
  for (const [f, lines] of Object.entries(files)) await writeFile(join(dir, f), lines.join("\n"));
  const { stdout } = await promisify(execFile)(semgrep!, ["scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--quiet", "--json", "--config", "rules.json", ...Object.keys(files)], { cwd: dir, maxBuffer: 1e8 }), out = JSON.parse(stdout);
  assert.deepEqual(out.errors, []);
  const lines = (file: string) => new Set(out.results.filter((r: any) => r.path === file).map((r: any) => r.start.line - 2)), pick = (file: string, list: string[], hit: boolean) => list.filter((_, i) => lines(file).has(i) === hit);
  assert.deepEqual([...pick("bad.go", GO_MISTAKES, false), ...pick("Bad.java", JAVA_MORE, false)], []);
  assert.deepEqual([...pick("ok.go", GO_HARMLESS, true), ...pick("Ok.java", JAVA_FINE, true)], []);
});
