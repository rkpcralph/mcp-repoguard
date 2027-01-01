import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { carriersFrom, importsOf, isArgument, phpImports, phpNames, rightObject } from "../src/carry.ts";
import { scanSource } from "../src/code.ts";
import { findProgram } from "../src/programs.ts";

test("finds the project's own files that a file loads", () => {
  const all = ["src/a.ts", "src/lib/db.ts", "src/lib/index.ts", "src/util.js", "app/views.py", "app/tools.py", "app/core/__init__.py", "app/core/run.py", "other/tools.py"], files = new Set(all), ends = Map.groupBy(all, (f) => f.slice(f.lastIndexOf("/") + 1));
  const of = (file: string, text: string) => importsOf(file, text, files, ends).sort();
  assert.deepEqual(of("src/a.ts", 'import x from "./lib/db";\nimport { y } from "./lib";\nconst u = require("./util.js"); import fs from "fs"; import z from "../../outside";'), ["src/lib/db.ts", "src/lib/index.ts", "src/util.js"]);
  assert.deepEqual(of("src/a.ts", 'import x from "@/lib/db.js"; import r from "react";'), ["src/lib/db.ts"]);
  assert.deepEqual(of("app/views.py", "from .tools import a\nfrom app.core import (run,\n  b)\nimport os, app.tools as t\n"), ["app/core/__init__.py", "app/core/run.py", "app/tools.py"]);
});

test("finds the function and the place of the parameter", () => {
  const js = "class A {\n  async find(db: Db, { id, b }: { id: string }) {\n    return q(id);\n  }\n}\nconst f = (x = g(1, 2), id) => q(id);\nfunction outer(id) { return list.map((n) => q(id + n)); }\nlist.map((id) => q(id));\n";
  const at = (line: number, col: number) => carriersFrom("a.ts", js, [{ kind: "k", given: "id", line, col }]).map((c) => `${c.owner}.${c.name}:${c.at}`);
  assert.deepEqual([at(3, 14), at(6, 35), at(7, 47), at(8, 20)], [["A.find:1"], [".f:1"], [".outer:0"], []]);
  assert.deepEqual(carriersFrom("a.py", "class R:\n    def look(self, db, *, name: str = 'id'):\n        db.execute(name)\n", [{ kind: "k", given: "name", line: 3, col: 20 }]).map((c) => c.at), [1]);
});

test("a common name only counts for the right object", () => {
  const c = { kind: "k", name: "createOne", at: 0, param: "x", file: "services/users.ts", owner: "UsersService" };
  for (const [text, want] of [["createOne(x)", true], ["usersService.createOne(\n  x)", true], ["this.users.createOne(x)", true], ["service.createOne(x)", false], ["const service = new UsersService(a);\nservice.createOne(x)", true], ["const users = new Other();\nusers.createOne(x)", false], ["other.createOne(x)", false]] as [string, boolean][])
    assert.equal(rightObject(text, text.split("\n").length, c), want, text);
  assert.equal(rightObject("service.makeInvoice(x)", 1, { ...c, name: "makeInvoice" }), true);
});

const PROJECT: Record<string, string> = {
  "lib/db.js": "const pool = require(\"mysql\").createPool({});\nfunction findUser(name) { return pool.query(\"SELECT * FROM u WHERE n = '\" + name + \"'\"); }\nconst byId = async (opts, id) => { return pool.query(`SELECT * FROM u WHERE id = ${id}`); };\nfunction safeUser(name) { return pool.query(\"SELECT * FROM u WHERE n = ?\", [name]); }\nfunction log(name) { console.log(name); return pool.query(\"SELECT 1\"); }\nmodule.exports = { findUser, byId, safeUser, log };\n",
  "routes/a.js": "const { findUser, byId, safeUser, log } = require(\"../lib/db.js\");\nconst userService = require(\"../services/user\");\nconst other = require(\"../services/other\");\napp.get(\"/1\", async (req, res) => { await findUser(req.query.name); }); // BAD\napp.get(\"/2\", async (req, res) => { await byId({}, req.params.id); }); // BAD\napp.get(\"/3\", async (req, res) => { await byId(req.query.x, 1); }); // OK\napp.get(\"/4\", async (req, res) => { await byId({}, Number(req.params.id)); }); // OK\napp.get(\"/5\", async (req, res) => { await safeUser(req.query.name); }); // OK\napp.get(\"/6\", async (req, res) => { await log(req.query.name); }); // OK\napp.get(\"/7\", async (req, res) => { const n = req.body.name; await userService.find(n); }); // BAD\napp.get(\"/8\", async (req, res) => { await userService.count(req.body.name); }); // OK\napp.get(\"/9\", async (req, res) => { await other.find(req.body.name); }); // OK\napp.get(\"/10\", async (req, res) => { run(req.body.name); }); // BAD\nfunction run(cmd) { require(\"child_process\").exec(\"ls \" + cmd); }\n",
  "services/other.js": "exports.find = (name) => name;\n",
  "services/user.js": "const db = require(\"../lib/db\");\nclass UserService {\n  async find(name) { return db.findUser(name); }\n  async count(name) { return db.safeUser(name); }\n}\nmodule.exports = new UserService();\n",
  "shop/tools.py": "import subprocess\nclass Repo:\n    def lookup(self, db, name: str):\n        return db.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\ndef ping(host, times=1):\n    return subprocess.run(\"ping \" + host, shell=True)\ndef safe_ping(host):\n    return subprocess.run([\"ping\", host])\n",
  "shop/views.py": "from flask import request\nfrom .tools import ping, safe_ping, Repo\nfrom shop import tools\nrepo = Repo()\ndef a():\n    ping(request.args.get(\"h\"))  # BAD\ndef b():\n    tools.ping(times=2, host=request.form[\"h\"])  # BAD\ndef c():\n    safe_ping(request.args.get(\"h\"))  # OK\ndef d():\n    repo.lookup(db, request.args[\"n\"])  # BAD\ndef e():\n    ping(\"x\", int(request.args[\"n\"]))  # OK\n",
};
test("follows visitor input through the project's own functions into other files", { skip: !(process.env.REPOGUARD_SEMGREP ?? findProgram("semgrep")) }, async () => {
  const root = await mkdtemp(join(tmpdir(), "rg-carry-"));
  for (const [f, text] of Object.entries(PROJECT)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  const r = await scanSource(root, () => false);
  assert.ok(typeof r !== "string", String(r));
  const want = Object.entries(PROJECT).flatMap(([f, t]) => t.split("\n").flatMap((l, i) => (/(\/\/|#) BAD$/.test(l) ? [`${f}:${i + 1}`] : []))).sort();
  assert.equal(want.length, 7);
  const found = r.issues.filter((i) => /-through-function$/.test(i.rule));
  assert.deepEqual(found.map((i) => `${i.file}:${i.line}`).sort(), want);
  assert.ok(found.every((i) => i.sure === "possible"));
  assert.match(found.find((i) => i.file === "routes/a.js")!.message, /through findUser\(\) in lib\/db\.js/);
  // A changed file is judged with the help of files that did not change.
  const part = await scanSource(root, () => false, { exactly: new Set([join(root, "shop/views.py")]) });
  assert.ok(typeof part !== "string"); assert.equal(part.issues.filter((i) => /-through-function$/.test(i.rule)).length, 3);
});

test("finds what a PHP file uses by name, and which argument a value is", () => {
  const names = phpNames(new Map([["a/db.php", "<?php\nfunction find_it($x) {}\n"], ["b/db.php", "<?php\nfunction find_it($x) {}\n"], ["src/Models/User.php", "<?php\nfinal class User { function find_it() {} }"], ["src/Other/User.php", "<?php\nclass User {}"], ["src/T.php", "<?php\ntrait T {}"]]));
  assert.deepEqual(phpImports("a/index.php", "<?php find_it(1);", names), ["a/db.php"]);
  assert.deepEqual(phpImports("src/C.php", "<?php\nuse App\\Models\\User;\nclass C { use T; function a(User $u) {} }", names).sort(), ["src/Models/User.php", "src/T.php"]);
  const c = { kind: "k", name: "go", at: 1, param: "$x", file: "a.php", owner: "" };
  for (const [text, want] of [["go(1, VALUE)", true], ["go(VALUE, 1)", false], ["go('a,b', f(1, 2) . VALUE)", true], ["go([1, 2],\n  trim(VALUE))", true], ["x(VALUE)", false], ["go(1, 2, VALUE)", false]] as [string, boolean][]) {
    const before = text.slice(0, text.indexOf("VALUE")).split("\n");
    assert.equal(isArgument(text, before.length, before.at(-1)!.length + 1, c), want, text);
  }
});

const PHP_PROJECT: Record<string, string> = {
  "index.php": "<?php\nrequire_once __DIR__ . '/lib/db.php';\n$a = find_user($_GET['name']); // BAD\n$b = by_id($_GET['id']); // OK\n$c = safe_user($_GET['name']); // OK\nrun_ping(2, $_POST['host']); // BAD\nrun_ping($_POST['host'], 'localhost'); // OK\nshow_error($_GET['m']); // BAD\nshow_safe($_GET['m']); // OK\nload_page($_GET['page']); // BAD\nlookup($_GET['q']); // BAD\nread_doc($_GET['f']); // BAD\nread_doc(basename($_GET['f'])); // OK\nfind_user(intval($_GET['name'])); // OK\n$p = $_GET[\"page\"]; if (in_array($p, [\"a\", \"b\"])) { load_page($p); } // OK\n$q = trim($_POST[\"q\"]);\nfind_user(\n  $q); // BAD\n",
  "lib/db.php": "<?php\nfunction find_user($name) { global $db; return mysqli_query($db, \"SELECT * FROM users\n   WHERE name = '\" . $name . \"'\"); }\nfunction by_id(int $id) { global $db; return mysqli_query($db, \"SELECT * FROM users WHERE id = $id\"); }\nfunction safe_user($name) { global $db; $s = $db->prepare(\"SELECT * FROM users WHERE name = ?\"); $s->execute([$name]); return $s; }\nfunction run_ping($times, $host = 'x') { return shell_exec(\"ping -c 1 \" . $host); }\nfunction show_error($message) { echo \"<p>\" . $message . \"</p>\"; }\nfunction show_safe($message) { echo \"<p>\" . htmlspecialchars($message) . \"</p>\"; }\nfunction load_page($page) { include \"pages/\" . $page . \".php\"; }\nfunction lookup($q) { return find_user(trim($q)); }\nfunction read_doc($f) { return file_get_contents(\"docs/\" . $f); }\n",
  "src/Models/Other.php": "<?php\nnamespace App\\Models;\nclass Other { public function find($x) { return $x; } public static function byName($n) { return 1; } }\n",
  "src/Models/User.php": "<?php\nnamespace App\\Models;\nclass User {\n    public function __construct(private \\PDO $pdo) {}\n    public function find(string $email, ?string $order = null): array {\n        $sql = \"SELECT * FROM users WHERE email = '$email'\";\n        return $this->pdo->query($sql)->fetchAll();\n    }\n    public static function byName($n) { return DB::select(\"select * from users where name = '$n'\"); }\n    public function count($x) { return strlen($x); }\n}\n",
  "src/UserController.php": "<?php\nnamespace App;\nuse App\\Models\\User;\nuse App\\Models\\Other;\nclass UserController {\n    public function __construct(private User $users, private Other $others) {}\n    public function a($request) { return $this->users->find($_GET['email']); } // BAD\n    public function b() { return $this->others->find($_GET['email']); } // OK\n    public function c() { return User::byName($_POST['n']); } // BAD\n    public function d() { return Other::byName($_POST['n']); } // OK\n    public function e() { return $this->users->count($_GET['email']); } // OK\n    public function f() { return $this->users->find('a@b.c', $_GET['email']); } // OK\n}\n"
};
test("follows visitor input through the project's own PHP functions into other files", { skip: !(process.env.REPOGUARD_SEMGREP ?? findProgram("semgrep")) }, async () => {
  const root = await mkdtemp(join(tmpdir(), "rg-carry-php-"));
  for (const [f, text] of Object.entries(PHP_PROJECT)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  const r = await scanSource(root, () => false);
  assert.ok(typeof r !== "string", String(r));
  const want = Object.entries(PHP_PROJECT).flatMap(([f, t]) => t.split("\n").flatMap((l, i) => (/\/\/ BAD$/.test(l) ? [`${f}:${i + 1}`] : []))).sort();
  const found = r.issues.filter((i) => /-through-function$/.test(i.rule));
  assert.equal(want.length, 9);
  assert.deepEqual(found.map((i) => `${i.file}:${i.line}`).sort(), want);
  assert.ok(found.every((i) => i.sure === "possible"));
  assert.match(found.find((i) => i.file === "index.php")!.message, /through find_user\(\) in lib\/db\.php/);
});

// One project in Java, C# and Go. An interface stands between the page and the mistake, and a second class has a function of the same name.
const TYPED_PROJECT: Record<string, string> = {
  "c/Api/OrdersController.cs": "namespace Api;\n[ApiController] public class OrdersController : ControllerBase {\n  private readonly IOrderRepo _orders; private readonly Mailer _mail;\n  public OrdersController(IOrderRepo orders, Mailer mail) { _orders = orders; _mail = mail; }\n  [HttpGet(\"1\")] public IActionResult A(string q) { return Ok(_orders.Search(q)); } // BAD\n  [HttpGet(\"2\")] public async Task<IActionResult> B(string q) { return Ok(await _orders.SafeAsync(q)); } // OK\n  [HttpGet(\"3\")] public IActionResult C(int q) { return Ok(_orders.Search(\"\" + q)); } // OK\n  [HttpGet(\"4\")] public IActionResult D(string q) { return Ok(_mail.Search(q)); } // OK\n  [HttpGet(\"5\")] public IActionResult E(string q) { return Ok(Shell.Run(\"x\", host: q)); } // BAD\n  [HttpGet(\"6\")] public async Task<IActionResult> F([FromQuery] string q) { return Ok(await _orders.ByAsync(q)); } // BAD\n}\n",
  "c/Data/OrderRepo.cs": "namespace Data;\npublic interface IOrderRepo { object Search(string q); Task<object> SafeAsync(string q); Task<object> ByAsync(string q); }\npublic class OrderRepo : IOrderRepo {\n  public object Search(string q) => _db.Orders.FromSqlRaw(\"select * from o where n='\" + q + \"'\").ToList();\n  public async Task<object> SafeAsync(string q) { return await con.QueryAsync(\"select * from o where n=@q\", new { q }); }\n  public async Task<object> ByAsync(string q) { return await con.QueryAsync<Order>($\"select * from o where n='{q}'\"); }\n}\npublic class Mailer { public object Search(string q) { return q; } }\npublic static class Shell { public static int Run(string a, string host) { Process.Start(\"sh\", \"-c ping \" + host); return 1; } }\n",
  "g/api/api.go": "package api\nimport (\"net/http\"; \"example.com/shop/store\"; \"example.com/shop/svc\"; \"github.com/gin-gonic/gin\")\ntype Users interface { ByName(ctx context.Context, name string) (*User, error); Safe(ctx context.Context, name string) error }\ntype Handler struct {\n\tusers Users\n\tfiles *svc.Files\n}\nfunc (h *Handler) A(c *gin.Context) { h.users.ByName(c, c.Query(\"n\")) } // BAD\nfunc (h *Handler) B(c *gin.Context) { h.users.Safe(c, c.Query(\"n\")) } // OK\nfunc (h *Handler) C(w http.ResponseWriter, r *http.Request) { h.files.Load(r.FormValue(\"f\")) } // BAD\nfunc (h *Handler) D(w http.ResponseWriter, r *http.Request) { store.Ping(1, r.PathValue(\"h\")) } // BAD\nfunc (h *Handler) E(w http.ResponseWriter, r *http.Request) { id, _ := strconv.Atoi(r.FormValue(\"n\")); store.Ping(id, \"x\") } // OK\nfunc (h *Handler) F(c *gin.Context) { var b In; if err := c.ShouldBindJSON(&b); err != nil { return }; h.users.ByName(c, b.Name) } // BAD\nfunc (h *Handler) G(c *gin.Context) { h.helper(c.Param(\"x\")) } // OK\n",
  "g/go.mod": "module example.com/shop\n",
  "g/store/store.go": "package store\ntype PG struct { db *sql.DB }\nfunc (p *PG) ByName(ctx context.Context, name string) (*User, error) { q := fmt.Sprintf(\"select * from u where n='%s'\", name); return p.db.QueryRowContext(ctx, q) }\nfunc (p *PG) Safe(ctx context.Context, name string) error { _, err := p.db.ExecContext(ctx, \"delete from u where n=$1\", name); return err }\nfunc Ping(times int, host string) error { return exec.Command(\"sh\", \"-c\", \"ping \"+host).Run() }\n",
  "g/svc/files.go": "package svc\ntype Files struct{}\nfunc (f *Files) Load(name string) ([]byte, error) { return f.read(\"/data/\" + name) }\nfunc (f *Files) read(path string) ([]byte, error) { return os.ReadFile(path) }\n",
  "j/db/Files2.java": "package db;\npublic class Files2 { public byte[] load(String kind, String name) throws IOException { return Files.readAllBytes(Paths.get(\"/data\", name)); } }\nclass Other { Object find(String n) { return n; } }\nclass Tools { static Object ping(String host) { return Runtime.getRuntime().exec(\"ping \" + host); } }\n",
  "j/db/UserRepo.java": "package db;\npublic class UserRepo { JdbcTemplate jdbc;\n  public List<User> byName(String name) { StringBuilder sb = new StringBuilder(\"select * from u where n='\"); sb.append(name); return jdbc.query(sb.toString(), m); }\n  public List<User> safe(String name) { return jdbc.query(\"select * from u where n=?\", m, name); }\n}\n",
  "j/svc/UserService.java": "package svc;\npublic interface UserService { Object find(String name); Object safe(String name); }\n",
  "j/svc/UserServiceImpl.java": "package svc; import db.UserRepo;\n@Service public class UserServiceImpl implements UserService {\n  private final UserRepo repo;\n  @Override public Object find(String name) { return repo.byName(name); }\n  @Override public Object safe(String name) { return repo.safe(name); }\n}\n",
  "j/web/UserController.java": "package web; import svc.UserService; import db.Files2;\n@RestController class UserController {\nprivate final UserService users; private final Other other; private final Files2 files;\n@GetMapping(\"/1\") public Object a(@RequestParam String n) { return users.find(n); } // BAD\n@GetMapping(\"/2\") public Object b(@RequestParam String n) { return users.safe(n); } // OK\n@GetMapping(\"/3\") public Object c(@RequestParam String n) { return other.find(n); } // OK\n@GetMapping(\"/4\") public Object d(@RequestParam Long n) { return users.find(\"\" + n); } // OK\n@PostMapping(\"/5\") public Object e(@RequestBody Dto d) { return users.find(d.getName().trim()); } // BAD\n@GetMapping(\"/6\") public Object f(@RequestParam String n) { return files.load(\"x\", n); } // BAD\n@GetMapping(\"/7\") public Object g(@RequestParam String n) { return files.load(n, \"x\"); } // OK\n@GetMapping(\"/8\") public Object h(@RequestParam String n) { return Tools.ping(n); } // BAD\n}\n",
};
test("follows visitor input into other Java, C# and Go files, also through an interface", { skip: !(process.env.REPOGUARD_SEMGREP ?? findProgram("semgrep")) }, async () => {
  const root = await mkdtemp(join(tmpdir(), "rg-carry-typed-"));
  for (const [f, text] of Object.entries(TYPED_PROJECT)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  const r = await scanSource(root, () => false);
  assert.ok(typeof r !== "string", String(r));
  const want = Object.entries(TYPED_PROJECT).flatMap(([f, t]) => t.split("\n").flatMap((l, i) => (/\/\/ BAD$/.test(l) ? [`${f}:${i + 1}`] : []))).sort();
  const found = r.issues.filter((i) => /-through-function$/.test(i.rule));
  assert.equal(want.length, 11);
  assert.deepEqual(found.map((i) => `${i.file}:${i.line}`).sort(), want);
  assert.ok(found.every((i) => i.sure === "possible"));
  assert.match(found.find((i) => i.file === "j/web/UserController.java")!.message, /through find\(\) in j\/svc\/UserServiceImpl\.java/);
  assert.deepEqual(r.gaps, []);
});
