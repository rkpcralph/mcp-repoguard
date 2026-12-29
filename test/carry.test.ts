import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { carriersFrom, importsOf, rightObject } from "../src/carry.ts";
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
