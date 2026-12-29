import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { scanSource } from "../src/code.ts";
import { findProgram } from "../src/programs.ts";
import { readsVisitor } from "../src/web.ts";

// Small web pages in the usual frameworks, tried with the real Semgrep. A line that ends in BAD must be reported, a line that ends in OK must not.
// They are kept as text here, because virus scanners remove files that look like this.
const B = "`", D = "$";
const PAGES: Record<string, string> = {
  "express.js": String.raw`const { exec, execSync } = require("child_process"); const cp = require("child_process"); const fs = require("fs"); const path = require("path"); const axios = require("axios"); const mathjs = require("mathjs");
app.get("/a", (req, res) => { exec("ping -c 2 " + req.body.address, () => {}); }); // BAD
app.get("/b", (req, res) => { const h = req.query.host; cp.exec(${B}ping ${D}{h}${B}); }); // BAD
app.get("/c", (req, res) => { execSync("ls " + req.params.dir); }); // BAD
app.get("/d", (req, res) => { res.json(mathjs.eval(req.body.eqn)); }); // BAD
app.get("/e", (req, res) => { const f = new Function("return " + req.query.f); f(); }); // BAD
app.get("/f", async (req, res) => { const q = { $where: ${B}this.name == '${D}{req.query.name}'${B} }; res.json(await Note.find(q)); }); // BAD
app.get("/g", async (req, res) => { const r = await fetch(req.query.url); res.json(await r.json()); }); // BAD
app.get("/h", async (req, res) => { const u = req.body.url; const r = await axios.get(u); res.json(r.data); }); // BAD
app.get("/i", (req, res) => { fs.readFile("files/" + req.query.name, (e, d) => res.json(d)); }); // BAD
app.get("/j", (req, res) => { res.sendFile(path.join(__dirname, req.params.name)); }); // BAD
app.get("/k", (req, res) => { db.query("SELECT * FROM t WHERE id = " + req.params.id, () => {}); }); // BAD
app.get("/l", async (req, res) => { const n = req.query.name; const r = await pool.query(${B}SELECT * FROM t WHERE n = '${D}{n}'${B}); res.json(r); }); // BAD
app.get("/m", async (req, res) => { res.json(await prisma.$queryRawUnsafe(${B}SELECT * FROM t WHERE id = ${D}{req.query.id}${B})); }); // BAD
app.get("/n", (req, res) => { res.redirect(req.query.next); }); // BAD
app.get("/o", (req, res) => { res.send("<h1>Hi " + req.query.name + "</h1>"); }); // BAD
app.get("/p", (req, res) => { const { name } = req.query; res.send(${B}<p>${D}{name}</p>${B}); }); // BAD
app.get("/q", (req, res) => { res.send(eval(req.query.x)); }); // BAD
app.post("/r", (req, res) => { fs.writeFileSync(path.join("up", req.files.f.name), "x"); }); // BAD
app.post("/s", async (req, res) => { const r = await knex.raw("select * from t where a = '" + req.body.a + "'"); res.json(r); }); // BAD
app.get("/t", (req, res) => { const f = "x/" + req.query.f; fs.createReadStream(f).pipe(res); }); // BAD
app.get("/A", (req, res) => { cp.execFile("ping", ["-c", "2", req.query.h]); }); // OK
app.get("/B", (req, res) => { db.query("SELECT * FROM t WHERE id = ?", [req.params.id], () => {}); }); // OK
app.get("/C", async (req, res) => { const r = await fetch("https://api.example.com/items/" + encodeURIComponent(req.params.id)); res.json(await r.json()); }); // OK
app.get("/D", (req, res) => { fs.readFile(path.join("files", path.basename(req.query.name)), (e, d) => res.json(d)); }); // OK
app.get("/E", (req, res) => { res.json({ name: req.query.name }); }); // OK
app.get("/F", (req, res) => { const m = /a(b)/.exec(req.query.s); res.json(m); }); // OK
app.get("/G", async (req, res) => { res.json(await prisma.$queryRaw${B}SELECT * FROM t WHERE id = ${D}{req.query.id}${B}); }); // OK
app.get("/H", (req, res) => { res.redirect("/items/" + Number(req.query.id)); }); // OK
app.get("/I", (req, res) => { const id = parseInt(req.query.id, 10); db.query("SELECT * FROM t WHERE id = " + id, () => {}); }); // OK
app.get("/J", async (req, res) => { const u = await User.findById(req.params.id); res.json(u.name); }); // OK
app.get("/K", async (req, res) => { const f = FILES[req.query.f]; fs.readFile(f, (e, d) => res.json(d)); }); // OK
app.get("/L", (req, res) => { res.send(escapeHtml(req.query.name)); }); // OK
app.get("/M", async (req, res) => { const r = await fetch(${B}https://api.example.com/users/${D}{req.params.id}/items${B}); res.json(await r.json()); }); // OK
app.get("/N", (req, res) => { const h = req.query.h; if (!ALLOWED_HOSTS.includes(h)) return res.end(); fetch("https://" + h + "/x"); }); // OK
app.get("/O", (req, res) => { const k = req.query.k; if (!allowedKeys.has(k)) return res.end(); db.query("SELECT * FROM t ORDER BY " + k); }); // OK
app.get("/u", (req, res) => { const h = req.query.h; if (!h.includes(".")) return res.end(); fetch("https://" + h + "/x"); }); // BAD
`,
  "next.ts": String.raw`import { exec } from "node:child_process"; import { readFile } from "node:fs/promises"; import { sql } from "./db";
export async function GET(request: Request) { const { searchParams } = new URL(request.url); const h = searchParams.get("host"); exec(${B}ping ${D}{h}${B}); return Response.json({}); } // BAD
export async function POST(request: Request) { const body = await request.json(); const r = await fetch(body.url); return Response.json(await r.json()); } // BAD
export async function PUT(req: NextRequest) { const f = req.nextUrl.searchParams.get("f"); return new Response(await readFile("data/" + f)); } // BAD
router.get("/k", async (ctx) => { ctx.body = await db.query("SELECT * FROM t WHERE a = '" + ctx.query.a + "'"); }); // BAD
fastify.get("/z", async (request, reply) => { return db.query("SELECT * FROM t WHERE a = '" + request.query.a + "'"); }); // BAD
export async function PATCH(request: Request) { const body = await request.json(); await db.query("UPDATE t SET a = $1", [body.a]); return Response.json({}); } // OK
export async function DELETE(request: Request) { const r = await fetch("https://api.example.com/v1", { method: "POST", body: await request.text() }); return Response.json(await r.json()); } // OK
`,
  "flask_app.py": String.raw`import os, subprocess, requests, sqlite3, pickle, yaml; from flask import Flask, request, redirect, render_template_string, send_file, escape; from markupsafe import Markup
@app.route("/a")
def a(): os.system("ping " + request.args.get("h")); return "" # BAD
@app.route("/b")
def b(): return subprocess.check_output(f"ls {request.args['d']}", shell=True) # BAD
@app.route("/c")
def c(): cur.execute("SELECT * FROM t WHERE a = '" + request.form["a"] + "'"); return "" # BAD
@app.route("/d")
def d(): cur.execute(f"SELECT * FROM t WHERE a = '{request.args.get('a')}'"); return "" # BAD
@app.route("/e")
def e(): return requests.get(request.args["url"]).text # BAD
@app.route("/f")
def f(): return open("files/" + request.args["f"]).read() # BAD
@app.route("/g")
def g(): return send_file("files/" + request.args["f"]) # BAD
@app.route("/h")
def h(): return redirect(request.args.get("next")) # BAD
@app.route("/i")
def i(): return render_template_string("<h1>" + request.args["n"] + "</h1>") # BAD
@app.route("/j")
def j(): return "<h1>Hi " + request.args["n"] + "</h1>" # BAD
@app.route("/k")
def k(): return f"<p>{request.args.get('n')}</p>" # BAD
@app.route("/l")
def l(): return str(eval(request.args["x"])) # BAD
@app.route("/m")
def m(): return pickle.loads(request.data) # BAD
@app.route("/n")
def n(): return Markup("<b>" + request.args["n"] + "</b>") # BAD
@app.route("/A")
def ok1(): cur.execute("SELECT * FROM t WHERE a = ?", (request.form["a"],)); return "" # OK
@app.route("/B")
def ok2(): return "<h1>Hi " + str(escape(request.args["n"])) + "</h1>" # OK
@app.route("/C")
def ok3(): return {"n": request.args["n"]} # OK
@app.route("/D")
def ok4(): return subprocess.check_output(["ls", request.args["d"]]) # OK
@app.route("/E")
def ok5(): return str(int(request.args["n"])) # OK
`,
  "fastapi_app.py": String.raw`import os, httpx, subprocess; from fastapi import FastAPI, Request; from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse
@app.get("/a")
def a(host: str): os.system("ping " + host); return {} # BAD
@app.get("/b")
async def b(name: str): cur.execute(f"SELECT * FROM t WHERE n = '{name}'"); return {} # BAD
@app.get("/c")
async def c(url: str): return httpx.get(url).text # BAD
@app.get("/d/{name}")
def d(name: str): return FileResponse("files/" + name) # BAD
@app.get("/e")
def e(name: str): return HTMLResponse(f"<h1>{name}</h1>") # BAD
@app.get("/f")
def f(next: str): return RedirectResponse(next) # BAD
@router.post("/g")
async def g(item: Item): subprocess.run("echo " + item.name, shell=True); return {} # BAD
@app.get("/A")
def ok1(id: int): os.system(f"lp -n {id}"); return {} # OK
@app.get("/B")
def ok2(name: str): cur.execute("SELECT * FROM t WHERE n = ?", (name,)); return {"name": name} # OK
`,
  "django_views.py": String.raw`import os, requests; from django.http import HttpResponse; from django.shortcuts import redirect; from django.utils.safestring import mark_safe; from django.utils.html import escape
def a(request): return HttpResponse("<h1>" + request.GET.get("n") + "</h1>") # BAD
def b(request): return User.objects.raw("SELECT * FROM t WHERE n = '%s'" % request.GET["n"]) # BAD
def c(request): connection.cursor().execute("SELECT * FROM t WHERE n = '" + request.POST["n"] + "'") # BAD
def d(request): os.system("ls " + request.GET["d"]) # BAD
def e(request): return redirect(request.GET.get("next")) # BAD
def f(request): return requests.get(request.POST.get("url")) # BAD
def g(request): return mark_safe("<b>" + request.GET["n"] + "</b>") # BAD
def h(request): return HttpResponse(open("files/" + request.GET["f"]).read()) # BAD
def ok1(request): return HttpResponse("<h1>" + escape(request.GET.get("n")) + "</h1>") # OK
def ok2(request): return User.objects.filter(name=request.GET["n"]) # OK
def ok3(request): return User.objects.raw("SELECT * FROM t WHERE n = %s", [request.GET["n"]]) # OK
def ok4(request):
    s = request.GET["s"]
    if s not in ALLOWED_SORT: s = "id"
    return User.objects.raw("SELECT * FROM t ORDER BY " + s) # OK
`,
  "shop.php": String.raw`<?php
$html .= '<pre>Hello ' . $_GET['name'] . '</pre>'; // BAD
$page['body'] .= "<script src='" . $_POST['src'] . "'></script>"; // BAD
$name = $_GET['n']; $html = "<p>{$name}</p>"; // BAD
header("Location: " . $_GET['next']); // BAD
header("location: https://" . $_GET['host'] . "/x"); // BAD
$pass = md5($pass); // BAD
$hash = sha1($pass_new); // BAD
$id = mysqli_real_escape_string($db, $_POST['id']); $q = "SELECT * FROM users WHERE user_id = $id;"; // BAD
mysqli_query($db, "SELECT * FROM t WHERE a = '" . $_GET['a'] . "'"); // BAD
$html .= '<pre>Hello ' . htmlspecialchars($_GET['name']) . '</pre>'; // OK
$html .= '<p>' . (int) $_GET['page'] . '</p>'; // OK
$user = find_user($_GET['id']); $html .= "<p>$user</p>"; // OK
header("Location: /items/" . $_GET['id']); // OK
header("Location: index.php?page=" . $_GET['page']); // OK
header("Location: $base/done"); // OK
header("X-Total: " . (int) $_GET['n']); // OK
$passed = md5($passed_file); // OK
$e = mysqli_real_escape_string($db, $_POST['e']); $q2 = "SELECT * FROM users WHERE email = '$e'"; // OK
$s = $_GET['sort']; if (!in_array($s, ['name', 'date'], true)) { $s = 'name'; } $pdo->query("SELECT * FROM t ORDER BY $s"); // OK
$n = $_GET['nn']; if (!is_numeric($n)) { exit; } $pdo->query("SELECT * FROM t WHERE id = $n"); // OK
$m = $_GET['mm']; if (strlen($m) > 3) { $pdo->query("SELECT * FROM t WHERE id = $m"); } // BAD
$fw = $_SERVER['HTTP_X_FORWARDED_FOR']; $lq = "INSERT INTO log (ip) VALUES ('{$fw}')"; // BAD
`,
  // Ways of working from well-built projects, which gave false alarms before.
  "normal.js": String.raw`app.get("/1", async (req, res) => { res.send(await renderPage(req.query.a)); }); // OK
app.get("/2", async (req, res) => { const r = await svc.make(req.query.a); res.send(r); }); // OK
app.get("/3", async (req, res) => { const { context } = sp.make(req.body); res.redirect(context); }); // OK
app.get("/4", async (req, res) => { const redirect = req.query.r; if (!isRedirectAllowed(redirect)) throw new Error("x"); res.redirect(redirect); }); // OK
app.get("/5", async (req, res) => { res.redirect(${B}./callback?${D}{new URLSearchParams(req.body)}${B}); }); // OK
app.get("/6", async (req, res) => { await reg.execute(req.params.name, 1); }); // OK
app.get("/7", async (req, res) => { const service = new Svc({ schema: req.schema }); const u = await service.go(req.body, req.user); res.redirect(302, u); }); // OK
app.get("/8", async (req, res) => { await pool.execute("SELECT * FROM t WHERE a = " + req.params.name); }); // BAD
app.get("/9", async (req, res) => { const x = await req.json(); res.redirect(x.u); }); // BAD
app.get("/10", (req, res) => { const u = req.query.u; if (u && isSafeUrl(u)) { return res.redirect(u); } res.end(); }); // OK
app.get("/11", (req, res) => { const u = req.query.u; if (u && u.length > 3) { return res.redirect(u); } res.end(); }); // BAD
`,
  "normal.py": String.raw`import sqlalchemy as sa
from flask import request, redirect
def a():
    ids = request.form.getlist("rowid")
    return db.session.execute(sa.select(T).filter(T.id.in_(ids))).scalars().all() # OK
def b():
    u = request.args.get("next")
    if u and _allow_redirect(u): return redirect(u) # OK
def c():
    u = request.args.get("next")
    if url_has_allowed_host_and_scheme(u, allowed_hosts=None): return redirect(u) # OK
def d(): return db.session.execute("SELECT " + request.args["x"]) # BAD
`,
  "normal.php": String.raw`<?php
class C { function a(Request $request) { return redirect(self::path($request->query('to'))); } // OK
function b(Request $request) { return redirect(static::path($request->query('to'))); } // OK
function c(Request $request) { $v = $this->validator->basic()->prepare($request->getParsedBody()); } // OK
function d(Request $request) { $u = $request->query('to'); if (!$this->isAllowedUrl($u)) { abort(404); } return redirect($u); } // OK
function e(Request $request) { return redirect($request->query('to')); } // BAD
function f(Request $request) { $s = $this->pdo->prepare("SELECT a FROM t WHERE b = " . $request->query('to')); } // BAD
}
$f = $_SERVER['argv'][1]; file_get_contents($f); // OK
$z = $_GET['z']; if ($z && is_local_url($z)) { header("Location: " . $z); } // OK
$y = $_GET['y']; if ($y && strlen($y)) { header("Location: " . $y); } // BAD
`,
};

test("mistakes in JavaScript, Python and PHP pages are found, and safe versions are left alone", { skip: findProgram("semgrep") ? false : "Semgrep is not installed" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "rg-pages-"));
  process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-"));
  delete process.env.REPOGUARD_SEMGREP;
  for (const [f, text] of Object.entries(PAGES)) await writeFile(join(dir, f), text);
  const r = await scanSource(dir, () => false);
  if (typeof r === "string") throw new Error(r);
  const seen = new Set(r.issues.filter((i) => i.sure !== "hint").map((i) => `${i.file}:${i.line}`)), missed: string[] = [], wrong: string[] = [];
  for (const [f, text] of Object.entries(PAGES)) text.split("\n").forEach((line, i) => {
    const at = `${f}:${i + 1}`;
    if (/BAD$/.test(line) && !seen.has(at)) missed.push(`${at} ${line}`);
    if (/OK$/.test(line) && seen.has(at)) wrong.push(`${at} ${line}`);
  });
  assert.deepEqual({ missed, wrong }, { missed: [], wrong: [] });
  // The second time nothing changed, so the answers are the same without Semgrep reading the files again.
  const again = await scanSource(dir, () => false);
  if (typeof again === "string") throw new Error(again);
  assert.equal(again.reused, r.files);
  assert.deepEqual(again.issues, r.issues);
});

test("the web rules only run on files that read what a visitor sends", () => {
  for (const [f, t] of [["a.js", "x(req.body.a)"], ["a.ts", "await request\n  .json()"], ["a.tsx", "c.req.query('a')"], ["a.py", "request.args"], ["a.py", '@app.get("/x")\ndef x(a: str): ...']]) assert.equal(readsVisitor(f!, t!), true, t);
  for (const [f, t] of [["a.js", "document.body.append(x)"], ["a.php", "$request->query"], ["a.py", "import os"]]) assert.equal(readsVisitor(f!, t!), false, t);
});
