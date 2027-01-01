import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { fakeTrivy } from "./fake.ts";
import { planOf } from "../src/commands.ts";
import { hook } from "../src/guard.ts";
import { interactive, isOn } from "../src/interactive.ts";
import { READ } from "../src/newdeps.ts";

const temp = (name: string) => mkdtemp(join(tmpdir(), `rg-${name}-`));
process.env.REPOGUARD_CONFIG_DIR = await temp("config");
process.env.CLAUDE_CONFIG_DIR = await temp("claude");
process.env.REPOGUARD_CACHE_DIR = await temp("cache");
const trivy = process.env.REPOGUARD_TRIVY = await fakeTrivy({ SchemaVersion: 2, Results: [] });
const settings = join(process.env.CLAUDE_CONFIG_DIR, "settings.json");
const realFetch = globalThis.fetch;
after(() => { globalThis.fetch = realFetch; });

const asked: string[] = [];
/** Stands in for the registry and the vulnerability databases. */
function world(o: { down?: boolean; along?: string[] } = {}) {
  asked.length = 0;
  globalThis.fetch = (async (input: any, init: any) => {
    const url = String(input), body = init?.body ? JSON.parse(init.body) : undefined; asked.push(url);
    if (o.down) return new Response("", { status: 400 });
    const m = /^https:\/\/registry\.npmjs\.org\/([^/]+(?:\/[^/]+)?)$/.exec(url), name = m && decodeURIComponent(m[1]!);
    if (name) return ["express", "evil-thing", "webby-thing", "other-web", "brandnew-thing"].includes(name) ? Response.json({ "dist-tags": { latest: "99.1.0" }, versions: { "99.1.0": { version: "99.1.0" } }, time: { created: name === "brandnew-thing" ? new Date().toISOString() : "2015-01-01T00:00:00Z", "99.1.0": "2020-01-01T00:00:00Z" } }) : new Response("", { status: 404 });
    if (url.includes(":dependencies")) return Response.json({ nodes: [{ relation: "SELF", versionKey: { name: "x", version: "1" } }, ...(o.along ?? []).map((n) => ({ relation: "DIRECT", versionKey: { name: n, version: "99.1.0" } }))] });
    if (url.startsWith("https://api.deps.dev/v3/systems/")) return /MAVEN\/packages\/org\.a%3Ab$|GO\/packages\/example\.com%2Fm$/.test(url) ? Response.json({ versions: [{ versionKey: { version: url.includes("/GO/") ? "v1.2.0" : "1.2.0" }, publishedAt: "2015-01-01T00:00:00Z" }] }) : new Response("", { status: 404 });
    if (url.startsWith("https://proxy.golang.org/")) return new Response("module example.com/m\nrequire (\n\texample.com/deep v0.1.0 // indirect\n)\nreplace (\n\texample.com/no v1.0.0\n)\n");
    if (url.startsWith("https://repo.packagist.org/p2/")) return Response.json({ packages: { "a/b": [{ version: "1.0.0", time: "2015-01-01T00:00:00Z" }] } });
    if (url.endsWith("/v1/querybatch")) return Response.json({ results: body.queries.map((q: any) => (q.package?.name === "evil-thing" ? { vulns: [{ id: "MAL-2024-1", modified: "2024-01-01T00:00:00Z" }] } : {})) });
    if (url.includes("/v1/vulns/")) return Response.json({ id: "MAL-2024-1", summary: "bad", affected: [{ package: { ecosystem: "npm", name: "evil-thing" }, versions: ["99.1.0"] }] });
    return Response.json({});
  }) as typeof fetch;
}
const ask = async (command: string, cwd: string, more: object = {}) => { const out = await hook(JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command }, cwd, ...more })); return out ? JSON.parse(out) : undefined; };
const names = (line: string) => planOf(line, "/p").packages.map((p) => `${p.ecosystem}:${p.name}${p.version ? `@${p.version}` : ""}`);

test("reads which packages a command installs", () => {
  for (const [line, want] of [
    ["npm install", []], ["npm ci", []], ["npm run add foo", []], ["echo npm install foo", []], ["git commit -m 'npm install foo'", []],
    ["npm i -D express@4.18.2 @types/node@latest", ["npm:express@4.18.2", "npm:@types/node"]],
    ["cd web && NODE_ENV=x npm install --save-dev a-b > log.txt 2>&1", ["npm:a-b"]], ["npm i ./local ../x file:y git+https://a.b/c user/repo https://a.b/c.tgz", []],
    ["npm i alias@npm:real@1.2.3", ["npm:real@1.2.3"]], ["npm --prefix web install express", ["npm:express"]], ["npm i --registry https://npm.example.com secret-name", []],
    ["pnpm add x-y; yarn add z-z & bun add q-q", ["npm:x-y", "npm:z-z", "npm:q-q"]], ["npx -y cowsay hello", ["npm:cowsay"]], ["npx -p some-pkg cmd", ["npm:some-pkg"]], ["pnpm exec tsc", []],
    ["python3 -m pip install 'requests[socks]==2.31.0' flask>=2 -r req.txt", ["PyPI:requests@2.31.0", "PyPI:flask"]], ["pip install -e . --index-url https://x.example a", []], ["uv add httpx", ["PyPI:httpx"]], ["uvx ruff check", ["PyPI:ruff"]],
    ["composer require monolog/monolog:3.1.0 --dev", ["Packagist:monolog/monolog@3.1.0"]], ["cargo add serde@1.0.1 --features derive", ["crates.io:serde@1.0.1"]], ["gem install rails", ["RubyGems:rails"]], ["dotnet add app.csproj package Newtonsoft.Json --version 13.0.1", ["NuGet:Newtonsoft.Json@13.0.1"]],
    ["go get -u golang.org/x/tools/cmd/stringer@v0.1.0 ./...", ["Go:golang.org/x/tools/cmd/stringer@0.1.0"]], ["go install github.com/A/b/v2@latest", ["Go:github.com/A/b/v2"]], ["go run . && go run ./x.go && go build ./...", []], ["go run example.com/m@v1.2.0 a/b.c/d", ["Go:example.com/m@1.2.0"]],
    ["mvn dependency:get -Dartifact=org.a:b:1.2.0:jar", ["Maven:org.a:b@1.2.0"]], ["mvn -q package", []], ["flutter pub add http dev:lints:^2.0.0 path:1.8.0", ["Pub:http", "Pub:lints", "Pub:path@1.8.0"]], ["dart pub global activate melos", ["Pub:melos"]],
    ["dotnet tool install -g dotnet-ef --version 8.0.1", ["NuGet:dotnet-ef@8.0.1"]], ["dotnet package add Serilog", ["NuGet:Serilog"]], ["deno add npm:chalk@5.0.0 jsr:@std/path", ["npm:chalk@5.0.0"]],
    ["npm create vite@latest my-app -- --template vue", ["npm:create-vite"]], ["npm init -y", []], ["npm init @scope/app", ["npm:@scope/create-app"]], ["yarn create @scope", ["npm:@scope/create"]],
    ["cat > README.md <<'EOF'\nnpm install foo\nEOF\nnpm i bar-x", ["npm:bar-x"]], ["npm i \\\n  bar-x", ["npm:bar-x"]], ["npm i $NAME", []], ["C:\\node\\npm.cmd install bar-x", ["npm:bar-x"]],
  ] as [string, string[]][]) assert.deepEqual(names(line), want, line);
});

test("knows which commands install what a project file says", () => {
  const b = (line: string) => planOf(line, "/p").builds.map((x) => `${x.tool}:${x.dir}`);
  for (const [line, want] of [["npm install", ["npm:/p"]], ["cd web && npm ci --omit=dev", ["npm:/p/web"]], ["npm --prefix api install", ["npm:/p/api"]], ["yarn", ["npm:/p"]], ["npm install x-y", []], ["npm run build", []], ["pip install -r requirements.txt", ["pip:/p"]], ["pip install flask", []],
    ["./mvnw -q test", ["maven:/p"]], ["mvn clean", []], ["./gradlew build", ["gradle:/p"]], ["gradle --version", []], ["go mod tidy", ["go:/p"]], ["go version", []], ["npm -v", []]] as [string, string[]][]) assert.deepEqual(b(line), want, line);
});

test("reads where a command commits, and what goes in", () => {
  const c = (line: string) => planOf(line, "/p").commits;
  assert.deepEqual(c("git commit -m 'x -a'"), [{ dir: "/p", all: false, paths: [] }]);
  assert.deepEqual(c("git add a.txt b && git commit -m x"), [{ dir: "/p", all: false, paths: ["/p/a.txt", "/p/b"] }]);
  for (const l of ["git add -A && git commit -m x", "git commit -am x", "git commit --all -m x"]) assert.equal(c(l)[0]!.all, true, l);
  assert.deepEqual(c("cd sub && git -C deep -c a=b commit -m x"), [{ dir: "/p/sub/deep", all: false, paths: [] }]);
  assert.deepEqual(c("git commit -m x a.txt"), [{ dir: "/p", only: true, all: false, paths: ["/p/a.txt"] }]);
  for (const l of ["git log", "git commit --dry-run", "echo git commit", "git commit-tree x"]) assert.deepEqual(c(l), [], l);
  assert.equal(c("git commit -m \"$(cat <<'EOF'\nIt's done; npm install foo\nEOF\n)\"").length, 1);
});

test("switching on and off changes only its own entry in the Claude settings", async () => {
  const before = { model: "x", hooks: { PreToolUse: [{ matcher: "Edit", hooks: [{ type: "command", command: "mine" }] }], Stop: [{ hooks: [{ type: "command", command: "bell" }] }] } };
  await writeFile(settings, JSON.stringify(before));
  const a = await temp("a"), b = await temp("b"), read = async () => JSON.parse(await readFile(settings, "utf8")), program = "/x/repoguard/server.mjs";
  assert.match(await interactive({ setting: "status" }, program), /^INTERACTIVE OFF/);
  await interactive({ setting: "on" }, program); await interactive({ setting: "on" }, program);
  await mkdir(join(a, "deeper"));
  let s = await read();
  assert.deepEqual([s.hooks.Stop.length, s.hooks.UserPromptSubmit.length, s.hooks.Stop[1].hooks[0].asyncRewake], [2, 1, true]);
  assert.equal(s.hooks.PreToolUse.length, 2); assert.deepEqual(s.hooks.PreToolUse[1].hooks[0].args, [program, "hook"]); assert.equal(s.model, "x");
  assert.equal(await isOn(a), true);
  assert.match(await interactive({ setting: "off", project: a }, program), /^INTERACTIVE OFF for /);
  assert.deepEqual([await isOn(a), await isOn(join(a, "deeper")), await isOn(b)], [false, false, true]);
  assert.match(await interactive({ setting: "status" }, program), /Off only for:/);
  await interactive({ setting: "off" }, program);
  assert.deepEqual(await read(), before);
  await interactive({ setting: "on", code: false }, program); assert.deepEqual([(await read()).hooks.Stop, "UserPromptSubmit" in (await read()).hooks], [before.hooks.Stop, false]);
  await interactive({ setting: "off", code: true }, program); assert.deepEqual(await read(), before);
  await interactive({ setting: "on", project: b }, program);
  assert.deepEqual([await isOn(a), await isOn(b), (await read()).hooks.PreToolUse.length], [false, true, 2]);
  await interactive({ setting: "off", project: b }, program);
  assert.deepEqual(await read(), before);
  await writeFile(settings, "{ broken");
  await assert.rejects(interactive({ setting: "on" }, program), /nothing was changed/);
  assert.equal(await readFile(settings, "utf8"), "{ broken"); assert.equal(await isOn(b), false);
  await writeFile(settings, "{}");
});

test("packages: quiet when off, one line when fine, a stop or a question when not", async () => {
  const dir = await temp("pkg"); world();
  await interactive({ setting: "off" }); assert.equal(await ask("npm i express", dir), undefined); assert.equal(asked.length, 0);
  await interactive({ setting: "on" });
  assert.equal(await ask("ls -la && npm test", dir), undefined); assert.equal(asked.length, 0);
  const ok = await ask("npm i express", dir);
  assert.equal(ok.systemMessage, "🟢 repoguard OK: express 99.1.0"); assert.equal(ok.hookSpecificOutput, undefined);
  // Without Trivy, one database is enough for npm, but not for PHP.
  process.env.REPOGUARD_TRIVY = join(dir, "no-trivy");
  assert.equal((await ask("npm i express", dir)).systemMessage, "🟢 repoguard OK: express 99.1.0");
  assert.match((await ask("composer require a/b", dir)).systemMessage, /^🟡 repoguard could not check a\/b 1\.0\.0 completely/);
  process.env.REPOGUARD_TRIVY = trivy;
  assert.equal((await ask("composer require a/b", dir)).systemMessage, "🟢 repoguard OK: a/b 1.0.0");
  const gone = (await ask("npm i expres", dir));
  assert.equal(gone.hookSpecificOutput.permissionDecision, "deny"); assert.match(gone.systemMessage, /does not exist.*Did you mean express/);
  assert.match((await ask("npm i express@9.9.9", dir)).systemMessage, /no version 9\.9\.9/);
  const bad = await ask("npm i express evil-thing", dir);
  assert.equal(bad.hookSpecificOutput.permissionDecision, "deny"); assert.match(bad.systemMessage, /known malware \(MAL-2024-1\)/);
  const fresh = await ask("npm i brandnew-thing", dir);
  assert.equal(fresh.hookSpecificOutput.permissionDecision, "ask"); assert.match(fresh.systemMessage, /only 0 day/);
  for (const [permission_mode, want] of [["auto", "deny"], ["bypassPermissions", "deny"], ["dontAsk", "deny"], ["default", "ask"], ["acceptEdits", "ask"]]) assert.equal((await ask("npm i brandnew-thing", dir, { permission_mode })).hookSpecificOutput.permissionDecision, want, permission_mode);
  await writeFile(join(dir, "package.json"), JSON.stringify({ dependencies: { "brandnew-thing": "^99.0.0" } }));
  assert.equal((await ask("npm i brandnew-thing", dir)).hookSpecificOutput.permissionDecision, undefined);
  await writeFile(join(dir, ".npmrc"), "@own:registry=https://npm.example.com/\n"); asked.length = 0;
  assert.equal(await ask("npm i @own/thing", dir), undefined); assert.equal(asked.length, 0);
  await mkdir(join(dir, "node_modules", ".bin"), { recursive: true }); await writeFile(join(dir, "node_modules", ".bin", "tsc"), "");
  assert.equal(await ask("npx tsc", dir), undefined);
  world({ down: true });
  const down = await ask("npm i other-thing", dir);
  assert.match(down.systemMessage, /^🟡 repoguard could not check/); assert.equal(down.hookSpecificOutput.permissionDecision, undefined);
});

test("also looks at the packages that a package brings along", async () => {
  await interactive({ setting: "on" }); const dir = await temp("along");
  // Answers are kept for a day, so each world asks about another package.
  world({ along: ["a-a", "b-b"] }); assert.equal((await ask("npm i other-web", dir)).systemMessage, "🟢 repoguard OK: other-web 99.1.0 and 2 packages it brings along");
  world({ along: ["a-a", "evil-thing"] }); const bad = await ask("npm i webby-thing", dir);
  assert.equal(bad.hookSpecificOutput.permissionDecision, "deny"); assert.match(bad.systemMessage, /webby-thing 99\.1\.0 brings along evil-thing 99\.1\.0, which is known malware/);
  world(); assert.equal((await ask("go get example.com/m/cmd/tool@v1.2.0", dir)).systemMessage, "🟢 repoguard OK: example.com/m 1.2.0 and 1 package it brings along");
  assert.match((await ask("go get example.org/unknown/x", dir)).systemMessage, /^🟡 .*not in the public list/);
  process.env.GOPRIVATE = "example.org/*"; asked.length = 0; assert.equal(await ask("go get example.org/unknown/x", dir), undefined); assert.equal(asked.length, 0); delete process.env.GOPRIVATE;
});

test("looks at packages that were just written in a project file", async () => {
  await interactive({ setting: "on" });
  const dir = await temp("written"), git = (...a: string[]) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...a], { stdio: "pipe" });
  const pom = (...d: string[]) => `<project><groupId>my.own</groupId><properties><v>1.2.0</v></properties><dependencies>${d.map((x) => { const [g, a, v] = x.split(":"); return `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId>${v ? `<version>${v}</version>` : ""}<exclusions><exclusion><groupId>no</groupId><artifactId>no</artifactId></exclusion></exclusions></dependency>`; }).join("")}</dependencies></project>`;
  git("init", "-q"); await mkdir(join(dir, "app")); await writeFile(join(dir, "app", "pom.xml"), pom("org.old:old:1.0")); await writeFile(join(dir, "package.json"), '{"dependencies":{"left":"^1.0.0"}}'); git("add", "."); git("commit", "-q", "-m", "1");
  world(); asked.length = 0;
  assert.equal(await ask("mvn package", dir), undefined); assert.equal(await ask("npm install", dir), undefined); assert.equal(asked.length, 0);
  await writeFile(join(dir, "app", "pom.xml"), pom("org.old:old:1.0", "org.a:b:${v}", "my.own:part:1"));
  assert.equal((await ask("mvn package", dir)).systemMessage, "🟢 repoguard OK: org.a:b 1.2.0");
  assert.equal(await ask("mvn test", dir), undefined, "told once");
  await writeFile(join(dir, "package.json"), '{"dependencies":{"left":"^1.0.0","evil-thing":"^99.0.0","own":"file:../own"}}');
  for (let i = 0; i < 2; i++) assert.match((await ask("npm install", dir)).systemMessage, /^🔴 .*evil-thing 99\.1\.0 is known malware/);
  await writeFile(join(dir, "package.json"), '{"dependencies":{"left":"^1.0.0","brandnew-thing":"99.1.0"}}');
  for (let i = 0; i < 2; i++) assert.equal((await ask("npm ci", dir, { permission_mode: "auto" })).hookSpecificOutput.permissionDecision, "deny");
  assert.equal((await ask("npm ci", dir)).hookSpecificOutput.permissionDecision, "ask"); assert.equal(await ask("npm ci", dir), undefined);
});

test("reads packages out of project files", () => {
  const n = (tool: string, text: string, file = "x") => READ[tool]!(text, file).map((p) => `${p.name}${p.version ? `@${p.version}` : ""}${p.spec ? ` ${p.spec}` : ""}`);
  assert.deepEqual(n("gradle", "dependencies {\n  implementation 'org.a:b:1.0'\n  // implementation 'no:no:1'\n  testImplementation(platform(\"org.c:d:2.0.1\"))\n  api(\"org.e:f:$v\")\n  implementation project(':x')\n}"), ["org.a:b@1.0", "org.c:d@2.0.1", "org.e:f"]);
  assert.deepEqual(n("gradle", '[versions]\nk = "1.9"\n[libraries]\na = { module = "g:a", version.ref = "k" }\nb = "g:b:2.0"\nc = { group = "g", name = "c" }\n', "libs.versions.toml"), ["g:a@1.9", "g:b@2.0", "g:c"]);
  assert.deepEqual(n("pip", "flask==3.0.0 # x\nrequests[socks]>=2,<3; python_version > '3'\n-r other.txt\ngit+https://a/b\n"), ["flask@3.0.0", "requests >=2,<3"]);
  assert.deepEqual(n("pip", "--index-url https://x.example\nsecret\n"), []);
  assert.deepEqual(n("go", "module m\nrequire example.com/a v1.0.0\nrequire (\n\texample.com/b v2.0.0\n\texample.com/c v1.0.0 // indirect\n)\nreplace (\n\texample.com/d v1.0.0\n)\n"), ["example.com/a@1.0.0", "example.com/b@2.0.0"]);
});

test("commits: a new key is stopped, old and unrelated ones are left alone", async () => {
  await interactive({ setting: "on" });
  const dir = await temp("git"), git = (...a: string[]) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...a], { stdio: "pipe" });
  const key = (n: string) => `const k = "ghp_${n.repeat(36)}";\n`.replace(n.repeat(36), `${n}bC3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5`.slice(0, 36));
  git("init", "-q"); await writeFile(join(dir, "old.js"), key("a")); git("add", "."); git("commit", "-q", "-m", "1");
  await writeFile(join(dir, "old.js"), `${key("a")}// more\n`); await writeFile(join(dir, "loose.js"), key("b")); await writeFile(join(dir, "fine.js"), "let a = 1;\n"); git("add", "old.js");
  assert.equal((await ask("git commit -m x", dir)).systemMessage, "🟢 repoguard OK: no passwords or keys in 1 changed file(s)");
  assert.match((await ask("git add fine.js && git commit -m x", dir)).systemMessage, /OK: .* 2 changed/);
  for (const line of ["git add loose.js && git commit -m x", "git add . && git commit -m x", "git add -A; git commit -m x"]) {
    const r = await ask(line, dir);
    assert.equal(r.hookSpecificOutput.permissionDecision, "ask", line); assert.match(r.systemMessage, /GitHub token in loose\.js:1/); assert.doesNotMatch(JSON.stringify(r), /ghp_/);
  }
  git("add", "loose.js"); await writeFile(join(dir, "loose.js"), "clean\n");
  assert.equal((await ask("git commit -m x", dir)).hookSpecificOutput.permissionDecision, "ask", "the staged version counts");
  assert.match((await ask("git add loose.js && git commit -m x", dir)).systemMessage, /^🟢/);
  await mkdir(join(dir, "sub")); assert.equal((await ask("git commit -m x", join(dir, "sub"))).hookSpecificOutput.permissionDecision, "ask");
  assert.equal(await ask("git commit -m x", await temp("nogit")), undefined);
  // A large built file is looked through too, for keys with a recognizable shape.
  await writeFile(join(dir, "big.js"), `${"var a = 1;\n".repeat(250_000)}var password = "kJ8#mQ2$xR5v";\n`); git("add", "big.js");
  assert.match((await ask("git commit -m x -- big.js", dir)).systemMessage, /^🟢/);
  assert.match((await ask("git commit -m x", dir)).systemMessage, /loose\.js/);
  await writeFile(join(dir, "big.js"), `${"var a = 1;\n".repeat(250_000)}${key("c")}`);
  assert.match((await ask("git add big.js && git commit -m x", dir)).systemMessage, /GitHub token in big\.js:250001/);
});

test("the program itself answers a hook and never blocks on nonsense", async () => {
  const run = (input: string) => spawnSync(process.execPath, [fileURLToPath(new URL("../src/server.ts", import.meta.url)), "hook"], { input, encoding: "utf8", env: process.env });
  assert.deepEqual([run(JSON.stringify({ hook_event_name: "PreToolUse", tool_input: { command: "ls" }, cwd: "/" }))].map((r) => [r.status, r.stdout]), [[0, ""]]);
  const odd = run("not json"); assert.equal(odd.status, 0); assert.match(JSON.parse(odd.stdout).systemMessage, /could not check/);
});
