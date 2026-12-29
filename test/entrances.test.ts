import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { closing, findEntrances, withoutComments } from "../src/entrances.ts";
import { reviewAccess } from "../src/tools.ts";

async function project(files: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), "rg-access-"));
  for (const [f, text] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  return root;
}
/** What was seen for each way in: "yes", "unclear" or "no", with "open" for pages that are usually open. */
async function seen(files: Record<string, string>) {
  const r = await findEntrances(await project(files), () => false);
  assert.deepEqual(r.gaps, []);
  return Object.fromEntries(r.entrances.map((e) => [e.what, (e.login.length ? "yes" : e.maybe.length ? "unclear" : "no") + (e.open ? " open" : "")]));
}

test("PHP pages: checks in the page, in an included file, and switched off", async () => {
  assert.deepEqual(await seen({
    "public_site/inc.php": "<?php function start_page() { return $_SESSION['uid'] ?? null; }",
    "public_site/guard.php": "<?php if (!isset($_SESSION['uid'])) { header('Location: /login.php'); exit; }",
    "public_site/direct.php": "<?php if (!$_SESSION['uid']) exit; echo 1;",
    "public_site/guarded.php": "<?php require __DIR__ . '/guard.php'; echo $_GET['id'];",
    "public_site/helper.php": "<?php require 'inc.php'; $me = start_page(); echo 1;",
    "public_site/setup.php": "<?php echo $_GET['id']; $db->query('DELETE FROM users');",
    "public_site/off.php": "<?php // require_login();\n echo $_GET['id'];",
    "public_site/login.php": "<html><form></form></html>",
    "public_site/part.php": "<?php if (!defined('IN_SITE')) exit; echo $_GET['id'];",
    "public_site/settings.php": "<?php return ['name' => strtolower('X')];",
    "src/Thing.php": "<?php\nnamespace App;\nclass Thing {\n  public function save() { echo $_POST['id']; }\n}\n",
  }), {
    "page /public_site/direct.php": "yes", "page /public_site/guarded.php": "yes", "page /public_site/helper.php": "unclear",
    "page /public_site/setup.php": "no", "page /public_site/off.php": "no", "page /public_site/login.php": "no open",
  });
});

test("Laravel: groups, route files loaded inside a group, and match()", async () => {
  assert.deepEqual(await seen({
    "routes/web.php": "<?php\nRoute::get('/news', [NewsController::class, 'show']);\nRoute::middleware(['auth'])->group(function () {\n  Route::post('/orders/{id}', [OrderController::class, 'save']);\n  require __DIR__.'/admin.php';\n});\nRoute::match(['get', 'post'], 'hook/x', [HookController::class, 'run']);\n",
    "routes/admin.php": "<?php\nRoute::delete('/users/{id}', [UserController::class, 'drop']);\n",
  }), { "GET /news": "no", "POST /orders/{id}": "yes", "MATCH /hook/x": "no", "DELETE /users/{id}": "yes" });
});

test("Express: checks in the route, before it, on a mounted router and in route() chains", async () => {
  assert.deepEqual(await seen({
    "app.js": "const admin = require('./admin');\nrouter.route('/notes/:id').get(show).delete(validateToken, drop);\napp.get('/open', (req, res) => res.send('x'));\napp.post('/own', requireLogin, (req, res) => db.save(req.body.id));\napp.use('/admin', requireAdmin, admin);\napp.use(authenticate);\napp.use('/late', require('./late'));\nconst x = async () => { await api.post('/client/call', data); };\n",
    "admin.js": "router.delete('/users/:id', (req, res) => res.send('x'));\n",
    "late.js": "router.get('/late/:id', (req, res) => res.send('x'));\n",
  }), { "GET /late/:id": "yes", "GET /open": "no", "POST /own": "yes", "GET /notes/:id": "no", "DELETE /notes/:id": "yes", "DELETE /users/:id": "yes" });
});

test("Next.js: a helper that calls a login check is unclear, not missing", async () => {
  assert.deepEqual(await seen({
    "src/lib/request.ts": "export async function parseRequest(request) { const a = await checkAuth(request); return a; }\nexport async function checkAuth(r) { return r.cookies; }\n",
    "src/app/api/a/[id]/route.ts": "export async function DELETE(request) { const { error } = await parseRequest(request); await db.delete(1); }\n",
    "src/app/api/b/route.ts": "export async function POST(request) { return Response.json({}); }\n",
    "src/actions.ts": "\"use server\";\nexport async function removeItem(id) { const s = await getServerSession(); await db.delete(id); }\n",
  }), { "DELETE /api/a/[id]": "unclear", "POST /api/b": "no", "server action removeItem": "yes" });
});

test("Flask, FastAPI and Django", async () => {
  assert.deepEqual(await seen({
    "flaskapp.py": "@app.route('/login', methods=['POST'])\ndef login():\n    return 'x'\n\n@app.route('/mine/<int:id>')\n@login_required\ndef mine(id):\n    return 'x'\n\nclass Topic(MethodView):\n    decorators = [login_required]\n    def get(self):\n        return 'x'\n\nclass Avatar(MethodView):\n    def get(self):\n        return 'x'\n\nregister_view(bp, routes=['/topic/<int:id>'], view_func=Topic.as_view('topic'))\nbp.add_url_rule('/avatar', view_func=Avatar.as_view('avatar'))\n",
    "api.py": "@router.get('/items/{id}')\ndef items(id: int, session: Session):\n    return session.get(Item, id)\n\n@router.get('/me')\ndef me(user: User = Depends(get_current_user)):\n    return user\n",
    "shop/urls.py": "urlpatterns = [path('pay/<int:id>/', views.pay), path('about/', views.about)]\n",
    "shop/models.py": "class Order:\n    def pay(self):\n        return 1\n",
    "shop/views.py": "@login_required\ndef pay(request, id):\n    return 1\n\ndef about(request):\n    return 1\n",
  }), { "POST /login": "no open", "GET /mine/<int:id>": "yes", "any /topic/<int:id>": "yes", "any /avatar": "no", "GET /items/{id}": "no", "GET /me": "yes", "any /pay/<int:id>/": "yes", "any /about/": "no" });
});

test("the list puts what matters first, asks to read the code and never says that all is well", async () => {
  const root = await project({
    "a.php": "<?php if (!$_SESSION['uid']) exit; $db->query('DELETE FROM t WHERE id=' . (int) $_POST['id']);",
    "z.php": "<?php echo $_GET['id']; $db->query('DELETE FROM users');",
    "bot.js": "const a = await client.chat.completions.create({ messages });\n",
  });
  await writeFile(join(root, "ask.php"), "<?php function ask($q) { return post(['messages' => [['role' => 'system', 'content' => $q]]]); }");
  const text = await reviewAccess({ path: root });
  assert.match(text, /ask\.php:1/);
  assert.match(text, /^REVIEW: 2 way\(s\)/);
  assert.ok(text.indexOf("z.php") < text.indexOf("a.php"));
  assert.match(text, /\*\*none seen\*\*/);
  assert.match(text, /bot\.js:1/);
  assert.match(text, /not a verdict/);
  assert.doesNotMatch(text, /CLEAN/);
  assert.match(await reviewAccess({ path: root, limit: 1 }), /1 more; raise "limit"/);
  assert.match(await reviewAccess({ path: await project({ "a.txt": "x" }) }), /^NOTHING TO CHECK/);
});

test("text in a project cannot break out of the table, and odd code does not hang", async () => {
  const root = await project({ "app.js": "app.get('/a|b<img src=x>`', (req, res) => 1);\n", "deep.js": `app.get('/d', ${"(".repeat(50_000)}\n`, "q.php": `<?php ${"/* ".repeat(30_000)}` });
  const start = Date.now(), text = await reviewAccess({ path: root });
  assert.ok(Date.now() - start < 20_000);
  for (const row of text.split("\n").filter((l) => l.startsWith("| ") && l.includes("app.js"))) assert.equal(row.match(/(?<!\\)\|/g)!.length, 8);
  assert.equal(withoutComments("<?php /* a\nb */ echo '//x'; // y", "php"), "<?php     \n     echo '//x';     ");
  assert.equal(closing("(a ')' b) c", 0), 9);
});
