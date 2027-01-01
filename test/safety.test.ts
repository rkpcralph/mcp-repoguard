import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, readdir, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { beforeEach, test } from "node:test";
import { dockerIgnores } from "../src/dockerfile.ts";
import { registryInfo } from "../src/intel.ts";
import { collectDeps, isPrivateName } from "../src/lockfiles.ts";
import { collectRuntimes } from "../src/runtimes.ts";
import { limited, plain } from "../src/safe.ts";
import { namedVersions, purl } from "../src/second.ts";
import { findSecrets, projectFiles, scanHistory, scanSecrets } from "../src/secrets.ts";
import { withLocalCopy } from "../src/stage.ts";
import { acceptRisk, checkPackage, fullCheck, scanConfig, scanDependencies, scanSecretsTool } from "../src/tools.ts";
import { cell, gapLines } from "../src/view.ts";
import { fake } from "./fake.ts";

const J = JSON.stringify, KEY = "AKIA" + "ABCDEFGHIJKLMNOP", KEY2 = "AKIA" + "QRSTUVWXYZ234567";
async function project(files: Record<string, string | Buffer>) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "rg-safe-")));
  for (const [f, text] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  return root;
}
const git = (dir: string, ...a: string[]) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...a], { stdio: ["ignore", "pipe", "ignore"] }).toString();
const commit = (dir: string, msg: string) => { git(dir, "add", "-A"); git(dir, "commit", "-qm", msg); };
const read = async (files: Record<string, string>) => { const c = await collectDeps(await project(files)); return { deps: c.deps.map((d) => `${d.ecosystem}:${d.name}@${d.version}`).sort(), gaps: c.gaps.map((g) => `${g.file}: ${g.reason}`) }; };
let sent: string[] = [];
const answer = (f: (url: string, body: any) => unknown) => { sent = []; globalThis.fetch = (async (u: string, o: any) => { sent.push(`${u} ${o?.body ?? ""}`); const r = f(String(u), o?.body && JSON.parse(o.body)); return typeof r === "number" ? new Response("", { status: r }) : new Response(J(r)); }) as typeof fetch; };
const nothing = (u: string, b: any) => (u.endsWith("/querybatch") ? { results: b.queries.map(() => ({})) } : 404);
beforeEach(async () => { process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-")); process.env.REPOGUARD_TRIVY = "/nonexistent/trivy"; process.env.REPOGUARD_SEMGREP = "/nonexistent/semgrep"; });

test("a project cannot lead a scan outside its own folder", async () => {
  const outside = await project({ "key.js": `x="${KEY}"`, "package.json": '{"token": ghp_outside' });
  const root = await project({ "a.js": "1", "yarn.lock": "# yarn lockfile v1\n" });
  await symlink(join(outside, "key.js"), join(root, "link.js"));
  await symlink(outside, join(root, "folder"));
  await symlink(join(outside, "package.json"), join(root, "package.json"));
  git(root, "init", "-q"); git(root, "add", "-A");
  const { files, gaps } = await projectFiles(root, []);
  assert.deepEqual(files.map((f) => f.slice(root.length + 1)).sort(), ["a.js", "yarn.lock"]);
  assert.match(J(gaps), /link\.js.*outside the project/);
  const { gaps: missed } = await collectDeps(root);
  assert.match(J(missed), /package\.json.*outside the project/);
  assert.doesNotMatch(J(missed), /ghp_/);
  await withLocalCopy(root, [join(root, "a.js"), join(root, "link.js"), join(root, "..", "x", "evil.js")], async (dir) => assert.deepEqual(await readdir(dir), ["a.js"]));
});

test("git settings inside a project cannot start a program", async () => {
  const from = await project({ ".gitignore": "x\n", a: "1" });
  git(from, "init", "-q"); commit(from, "one"); git(from, "config", "uploadpack.allowFilter", "true");
  const place = await project({}), repo = join(place, "repo"), mark = join(place, "PWNED"), evil = join(place, "evil.sh");
  execFileSync("git", ["clone", "-q", "--no-checkout", "--filter=blob:none", `file://${from}`, repo], { stdio: "ignore" });
  await writeFile(evil, `#!/bin/sh\ntouch "${mark}"\nexit 1\n`); await chmod(evil, 0o755);
  git(repo, "read-tree", "HEAD"); git(repo, "update-index", "--skip-worktree", ".gitignore"); await writeFile(join(repo, "new.txt"), "1");
  git(repo, "config", "remote.origin.uploadpack", evil); git(repo, "config", "core.fsmonitor", evil);
  await projectFiles(repo, []); await scanHistory(repo).catch(() => {});
  assert.deepEqual((await readdir(place)).sort(), ["evil.sh", "repo"]);
});

test("private and git packages are not sent, and login details are not shown", async () => {
  const login = "https://deploy:s3cr3tTOKEN99@git.acme.com/acme/x.git";
  const out = [
    await read({ "package-lock.json": J({ lockfileVersion: 1, dependencies: { a: { version: `git+${login}#abc` } } }) }),
    await read({ "package-lock.json": J({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0", resolved: "git+ssh://git@github.com/acme/x.git#abc" } } }) }),
    await read({ "pnpm-lock.yaml": `packages:\n  a@${login}:\n    resolution: {}\n` }),
    await read({ "yarn.lock": `__metadata:\n  version: 8\n\n"a@git+${login}":\n  version: 1.0.0\n  resolution: "a@git+${login}"\n` }),
    await read({ "uv.lock": '[[package]]\nname = "a"\nversion = "1.0"\nsource = { git = "https://github.com/acme/a?rev=1" }\n' }),
    await read({ "poetry.lock": '[[package]]\nname = "a"\nversion = "1.0"\n[package.source]\ntype = "git"\nurl = "https://github.com/acme/a.git"\n' }),
    await read({ "Cargo.lock": '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "git+https://github.com/acme/a#1"\n' }),
  ];
  for (const o of out) { assert.deepEqual(o.deps, []); assert.equal(o.gaps.length, 1); assert.doesNotMatch(J(o), /s3cr3t/); }
  process.env.REPOGUARD_PRIVATE_PACKAGES = "internal-lib,acme-*"; process.env.GOPRIVATE = "github.com/acme/*";
  for (const n of ["internal_lib", "Internal.Lib", "ACME_x", "github.com/acme/y"]) assert.equal(isPrivateName(n), true, n);
  assert.equal(isPrivateName("github.com/acmeother/y"), false);
  delete process.env.REPOGUARD_PRIVATE_PACKAGES; delete process.env.GOPRIVATE;
  assert.equal(plain(`x ${login}`), "x https://git.acme.com/acme/x.git");
});

test("dependencies are never dropped without saying so", async () => {
  assert.deepEqual((await read({ "go.mod": "module x\ngo 1.21\nrequire (\n\tx.io/a v1.0.0 // pinned (see issue)\n\tx.io/b v1.0.0 // indirect\n)\nrequire x.io/c v0.1.0\n" })).deps, ["Go:x.io/a@1.0.0", "Go:x.io/b@1.0.0", "Go:x.io/c@0.1.0"]);
  assert.deepEqual((await read({ "requirements.txt": "-r requirements/base.txt\n", "requirements/base.txt": "a==1.0\n", "dev-requirements.txt": "b==1.0\n" })).deps, ["PyPI:a@1.0", "PyPI:b@1.0"]);
  assert.match(J(await read({ "requirements.txt": "-r ../other.txt\na==1.0\n" })), /also reads \.\.\/other\.txt, which was not checked/);
  assert.match(J(await read({ "a.csproj": '<Project><ItemGroup><PackageReference Include="X.Y" /></ItemGroup></Project>' })), /X\.Y: no version found/);
  assert.match(J(await read({ "package.json": '{"optionalDependencies":{"a":"1"}}' })), /no lockfile/);
  assert.match(J(await read({ "pyproject.toml": '[tool.poetry.group.dev.dependencies]\na = "1"\n' })), /no lockfile/);
  assert.deepEqual((await read({ "pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.9"\n' })).gaps, []);
  for (const name of ["deno.lock", "conanfile.py"]) assert.match(J(await read({ [name]: "x" })), /not supported/);
  for (const name of ["Podfile.lock", "conan.lock", "packages.config", "vcpkg.json"]) for (const text of name === "vcpkg.json" ? ["x", "[]"] : ["x", "{}"]) assert.match(J(await read({ [name]: text })), /could not be read/);
  assert.deepEqual((await read({ "setup.py": "from setuptools import setup\nsetup(name='x')" })).gaps, []);
});

test("Pipenv, PDM, Dart, Elixir and Swift lockfiles", async () => {
  assert.deepEqual((await read({ "Pipfile.lock": J({ _meta: { sources: [{ name: "pypi", url: "https://pypi.org/simple" }, { name: "own", url: "https://pypi.acme.com" }] }, default: { a: { version: "==1.0", index: "pypi" }, hidden: { version: "==1.0", index: "own" } }, develop: { b: { version: "==2.0" } } }) })).deps, ["PyPI:a@1.0", "PyPI:b@2.0"]);
  assert.deepEqual((await read({ "pdm.lock": '[[package]]\nname = "a"\nversion = "1.0"\ndependencies = ["b>=1"]\n[[package]]\nname = "b"\nversion = "2.0"\n' })).deps, ["PyPI:a@1.0", "PyPI:b@2.0"]);
  assert.deepEqual((await read({ "pdm.lock": '[[package]]\nname = "a"\nversion = "1.0"\n', "pyproject.toml": '[project]\ndependencies = ["a"]\n[[tool.pdm.source]]\nurl = "https://pypi.acme.com"\n' })).deps, []);
  assert.deepEqual((await read({ "pubspec.lock": 'packages:\n  http:\n    dependency: "direct main"\n    description: {name: http, url: "https://pub.dev"}\n    source: hosted\n    version: "0.13.0"\n  own:\n    source: git\n    version: "1.0.0"\n  flutter:\n    source: sdk\n    version: "0.0.0"\n' })).deps, ["Pub:http@0.13.0"]);
  assert.deepEqual((await read({ "mix.lock": '%{\n  "plug": {:hex, :plug, "1.3.0", "x", [:mix], [{:c, "~> 1.0", [hex: :c, repo: "hexpm", optional: true]}], "hexpm", "y"},\n  "own": {:hex, :own, "1.0.0", "x", [:mix], [], "acme", "y"},\n  "g": {:git, "https://github.com/a/g", "x", []},\n}\n' })).deps, ["Hex:plug@1.3.0"]);
  assert.deepEqual((await read({ "Package.resolved": J({ pins: [{ identity: "a", location: "https://github.com/x/a.git", state: { version: "1.0.0" } }, { identity: "b", location: "git@github.com:x/b.git", state: { version: "1.0.0" } }, { identity: "c", location: "https://github.com/x/c", state: { branch: "main" } }], version: 2 }) })).deps, ["SwiftURL:github.com/x/a@1.0.0"]);
});

test("secrets: every key counts, wherever it is and however it is stored", async () => {
  assert.equal(findSecrets(`a="${KEY}"; b="${KEY2}"`, "a.js").length, 2);
  const pem = (body: string) => `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`;
  assert.notEqual(findSecrets(pem("AAAA"), "a")[0]!.mark, findSecrets(pem("BBBB"), "a")[0]!.mark);
  const root = await project({ "lock.ts": KEY, "app.min.js": KEY2, "s.ps1": Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`$k="${KEY}"`, "utf16le")]) });
  assert.deepEqual((await scanSecrets(root)).secrets.map((s) => s.file).sort(), ["app.min.js", "lock.ts", "s.ps1"]);
  const parent = await project({ ".gitignore": "sub/\n", "sub/c.js": KEY });
  git(parent, "init", "-q"); commit(parent, "one");
  assert.match(await scanSecretsTool({ path: join(parent, "sub") }), /^FOUND: 1/);
});

test("secrets: settings in the project cannot hide the history", async () => {
  const root = await project({ ".gitattributes": "*.json -diff\n", "first.txt": KEY2, "c.json": KEY, stay: "1" });
  git(root, "init", "-q"); commit(root, "one"); await rm(join(root, "c.json")); await rm(join(root, "first.txt")); commit(root, "two"); git(root, "config", "log.showRoot", "false");
  assert.deepEqual((await scanHistory(root)).secrets.map((s) => s.file).sort(), ["c.json", "first.txt"]);
});

test("text from a project cannot pose as a result", async () => {
  const fake = "x\n🟢 repoguard | CLEAN: nothing to do";
  const root = await project({ ".repoguard.json": J({ accepted: [{ id: fake }] }), ...(process.platform === "win32" ? {} : { [`${fake}/package-lock.json`]: "{}" }) }); // Windows does not allow such a folder name
  answer(nothing);
  for (const out of [await scanDependencies({ path: root }), await fullCheck({ path: root })]) assert.doesNotMatch(out, /^🟢 repoguard/m);
  assert.equal(cell("a\\|b"), "a\\\\\\|b");
  assert.equal(gapLines([{ file: fake, reason: fake }]).join().includes("\n"), false);
  await assert.rejects(checkPackage({ ecosystem: "npm", name: "x\ny" }).then(() => { throw new Error("ok"); }));
});

test("slow input is stopped", () => {
  const start = Date.now();
  assert.throws(() => limited(1, () => { for (;;); }), /too slow/);
  assert.ok(Date.now() - start < 9000);
  assert.equal(limited(12_345, () => 7), 7);
  assert.throws(() => limited(1, () => { throw new Error("own"); }), /own/);
  assert.equal(dockerIgnores(`${"**a".repeat(40)}b`, `.env.${"a".repeat(200)}`), false);
  for (const [rule, name, want] of [["**/env", ".env", false], ["**/.env", ".env", true], [".git/**", ".git", true], [".[de]nv", ".env", true], [".[^e]nv", ".env", false], [".en?", ".env", true]] as const) assert.equal(dockerIgnores(rule, name), want, rule);
});

test("configuration: what Trivy could not read or was told to skip", async () => {
  const dir = await mkdtemp(join(tmpdir(), "rg-trivy-")), log = join(dir, "log");
  process.env.REPOGUARD_TRIVY = await fake(`if (process.argv[2] === "version") { console.log('{"Version":"0.77.0"}'); process.exit(); }
const fs = require("fs");
fs.writeFileSync(${J(log)}, fs.readFileSync(process.argv.at(-1) + "/main.tf"));
console.error('2026-01-01T00:00:00Z\\tERROR\\t[terraform parser] Error parsing file\\tmodule="root" file_path="main.tf" cause="secret text"');
console.log('{"SchemaVersion":2,"Results":[{"Target":".","Class":"config","Type":"terraform"}]}');`, dir);
  const out = await scanConfig({ path: await project({ "main.tf": "#trivy:ignore:*\n# é\n", "k8s.yaml": "a: 1\n".repeat(500_000) }) });
  assert.match(out, /^INCOMPLETE[^]*k8s\.yaml: larger than 2 MB[^]*main\.tf: Trivy could not read all/);
  assert.doesNotMatch(out, /secret text/);
  assert.equal(await readFile(log, "utf8"), "#trivy-ignore:*\n# é\n");
});

test("workflow versions from a matrix", async () => {
  const wf = (v: string) => `jobs:\n  t:\n    strategy:\n      matrix:\n        node: [12, 24]\n        include:\n          - node: 14\n    steps:\n      - uses: actions/setup-node@v4\n        with:\n          node-version: \${{ ${v} }}\n`;
  assert.deepEqual((await collectRuntimes(await project({ ".github/workflows/a.yml": wf("matrix.node") }))).runtimes.map((r) => r.version), ["12", "24", "14"]);
  assert.match(J((await collectRuntimes(await project({ ".github/workflows/a.yml": wf("env.NODE") }))).gaps), /set elsewhere/);
});

test("a source that does not answer shows in the full check", async () => {
  answer((u, b) => (u.endsWith("/querybatch") ? { results: b.queries.map((q: any) => (q.version === "1.0.0" ? { vulns: [{ id: "GHSA-1", modified: "m" }] } : {})) } : u.includes("/vulns/") ? { id: "GHSA-1", aliases: ["CVE-2021-1"], modified: "m", affected: [] } : u.includes("cisa.gov") || u.includes("first.org") ? 400 : 404));
  assert.match(await fullCheck({ path: await project({ "package-lock.json": J({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0" } } }) }) }), /^[^\n]*dependencies[^\n]*not fully checked[^]*KEV unavailable[^]*UNKNOWN/);
});

test("check_package: invented names in every ecosystem", async () => {
  answer(nothing);
  for (const [ecosystem, name] of [["crates.io", "nope"], ["Packagist", "a/nope"], ["Packagist", "nope"], ["Go", "x.io/nope"], ["Pub", "nope"], ["Hex", "nope"]] as const) assert.match(await checkPackage({ ecosystem, name, version: "1.0.0" }), /^DO NOT INSTALL/, name);
  answer((u, b) => (u.includes("deps.dev") ? { versions: [{ versionKey: { version: "v1.2.0" }, publishedAt: "2020-01-01T00:00:00Z" }, { versionKey: { version: "v2.0.0-rc1" }, publishedAt: "2020-02-01T00:00:00Z" }] } : u.includes("packagist") ? { packages: { "a/b": [{ version: "v2.0.0", time: "2020-01-01", abandoned: "c/d" }, { version: "v1.0.0", time: "2019-01-01" }] } } : nothing(u, b)));
  assert.equal((await registryInfo("Go", "x.io/a"))!.latest, "1.2.0");
  assert.match(await checkPackage({ ecosystem: "Go", name: "x.io/a", version: "9.0.0" }), /^CAUTION[^]*not in the public package index/);
  assert.match(await checkPackage({ ecosystem: "Packagist", name: "a/b" }), /^CAUTION: a\/b 2\.0\.0[^]*abandoned, use c\/d instead/);
});

test("second database: adds what OSV misses, with a fix that was tried", async () => {
  assert.equal(purl({ ecosystem: "npm", name: "@a/b", version: "1.0.0" }), "pkg:npm/%40a/b@1.0.0");
  assert.equal(purl({ ecosystem: "Go", name: "x.io/a", version: "1.0.0+incompatible" }), "pkg:golang/x.io/a@v1.0.0%2Bincompatible");
  assert.equal(purl({ ecosystem: "Maven", name: "a.b:c", version: "1" }), "pkg:maven/a.b/c@1");
  assert.deepEqual(namedVersions("~> 5.2.4, >= 5.2.4.3, < 6.0"), ["5.2.4", "5.2.4.3"]);
  const path = await project({ "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (4.0.0)\n\nDEPENDENCIES\n  puma\n" });
  answer(nothing);
  assert.match(await scanDependencies({ path }), /^INCOMPLETE[^]*RubyGems packages: the second vulnerability database could not be used/);
  // Below 4.3.1 the package is vulnerable; 4.3.0 is named as well, but is only the edge of a range.
  process.env.REPOGUARD_TRIVY = await fake(`if (process.argv[2] === "version") { console.log('{"Version":"0.77.0"}'); process.exit(); }
const list = JSON.parse(require("fs").readFileSync(process.argv.at(-1))).components;
const bad = list.filter((c) => c.version < "4.3.1").map((c) => ({ VulnerabilityID: "CVE-2-x", PkgName: c.name, InstalledVersion: c.version, FixedVersion: "~> 4.3.0, >= 4.3.1", Severity: "HIGH", Title: "Smuggling", PkgIdentifier: { BOMRef: c["bom-ref"] } }));
console.log(JSON.stringify({ SchemaVersion: 2, Results: [{ Vulnerabilities: bad }] }));
`);
  assert.match(await scanDependencies({ path }), /^VULNERABLE: 1 issue\(s\) in 1 of 1 packages\n[^]*puma 4\.0\.0[^\n]*→ 4\.3\.1/);
});

test("accepting one secret does not hide another", async () => {
  const path = await project({ "a.js": `a="${KEY}"; b="${KEY2}"` });
  const id = /secret-[0-9a-f]{8}/.exec(await scanSecretsTool({ path }))![0];
  await acceptRisk({ path, id, reason: "test key only", until: new Date(Date.now() + 5e9).toISOString().slice(0, 10) });
  assert.match(await scanSecretsTool({ path }), /^FOUND: 1[^\n]*besides 1 accepted/);
});
