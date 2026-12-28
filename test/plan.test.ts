import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { beforeEach, test } from "node:test";
import { dockerIgnores } from "../src/dockerfile.ts";
import { markerApplies, pepSatisfies, satisfies } from "../src/ranges.ts";
import { acceptRisk, checkPackage, fullCheck, scanConfig, scanDependencies, scanImage, scanSecretsTool } from "../src/tools.ts";
import { cell } from "../src/view.ts";

const J = JSON.stringify;
async function project(files: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), "rg-plan-"));
  for (const [f, text] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  return root;
}
beforeEach(async () => { process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-")); process.env.REPOGUARD_TRIVY = "/nonexistent/trivy"; process.env.REPOGUARD_SEMGREP = "/nonexistent/semgrep"; });

/** name -> version -> requirements; `bad` maps name@version to the versions that fix it. */
type Registry = Record<string, Record<string, { needs?: Record<string, string>; peers?: Record<string, string>; python?: string }>>;
function net(eco: "npm" | "PyPI", registry: Registry, bad: Record<string, string[]>, kev: string[] = []) {
  globalThis.fetch = (async (url: string, init: any) => {
    const u = new URL(String(url)), body = init?.body && JSON.parse(init.body);
    const reply = (x: unknown) => (x === undefined ? new Response("", { status: 404 }) : new Response(J(x)));
    const parts = decodeURIComponent(u.pathname).split("/").filter(Boolean);
    if (u.pathname.endsWith("/querybatch")) return reply({ results: body.queries.map((q: any) => (bad[`${q.package.name}@${q.version}`] ? { vulns: [{ id: `CVE-1-${q.package.name}`, modified: "m" }] } : {})) });
    if (u.pathname.includes("/vulns/")) {
      const name = parts.at(-1)!.slice(6);
      const fixes = [...new Set(Object.entries(bad).filter(([k]) => k.startsWith(`${name}@`)).flatMap(([, v]) => v))];
      return reply({ id: `CVE-1-${name}`, modified: "m", summary: "Flaw", database_specific: { severity: "HIGH" }, affected: [{ package: { ecosystem: eco, name }, ranges: fixes.map((fixed) => ({ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed }] })) }] });
    }
    if (u.host === "www.cisa.gov") return reply({ vulnerabilities: [{ cveID: "x" }, ...kev.map((cveID) => ({ cveID, dateAdded: "2024-01-01" }))] });
    if (u.host === "api.first.org") return reply({ data: [] });
    const versions = registry[u.host === "pypi.org" ? parts[1]! : parts[0]!];
    if (!versions) return reply(undefined);
    const latest = Object.keys(versions).at(-1)!;
    if (u.host === "registry.npmjs.org") {
      if (!parts[1]) return reply({ "dist-tags": { latest }, versions: { [latest]: { version: latest } }, time: {} });
      const v = versions[parts[1]];
      return reply(v && { dependencies: v.needs, peerDependencies: v.peers });
    }
    const v = versions[parts[2] === "json" ? latest : parts[2]!];
    return reply(v && { info: { version: latest, requires_python: v.python, requires_dist: Object.entries(v.needs ?? {}).map(([n, s]) => n + s) }, releases: {} });
  }) as typeof fetch;
}
const venv = (python: string, pkgs: Record<string, [version: string, ...needs: string[]]>) => ({
  ".venv/pyvenv.cfg": `version = ${python}\n`, ...Object.fromEntries(Object.entries(pkgs).map(([n, [v, ...needs]]) => [`.venv/lib/python3/site-packages/${n}-${v}.dist-info/METADATA`, `Name: ${n}\nVersion: ${v}\n${needs.map((r) => `Requires-Dist: ${r}\n`).join("")}`])),
});

test("version rules", () => {
  for (const [v, spec, want] of [["7.4.2", "<7,>=6", false], ["6.9", ">=6,<7", true], ["2.3.1", "~=2.2", true], ["3.0", "~=2.2", false], ["1.4.9", "~=1.4.5", true], ["1.5", "~=1.4.5", false], ["1.4.2", "==1.4.*", true], ["1.4.2", "!=1.4.*", false], ["1.0", "", true], ["1.0", "@ git", undefined]] as const)
    assert.equal(pepSatisfies(v, spec), want, `${v} ${spec}`);
  assert.equal(satisfies("npm", "4.18.1", "^4.17.0 || ^5"), true);
  assert.equal(satisfies("npm", "5.0.0", "^4.17.0"), false);
  assert.equal(satisfies("npm", "5.0.0", "workspace:*"), undefined);
  assert.equal(markerApplies('python_version < "3.9"', "3.13.1"), false);
  assert.equal(markerApplies('python_version >= "3.9" and sys_platform == "win32"', "3.13"), undefined);
  assert.equal(markerApplies('extra == "x"', "3.13"), false);
});
test("Python: a package that rejects the new version is a conflict, with the way out", async () => {
  net("PyPI", { a: { "1.0": {}, "2.0": {} }, b: { "1.0": { needs: { a: "<2" } }, "1.5": { needs: { a: ">=1" } } } }, { "a@1.0": ["2.0"] });
  const out = await scanDependencies({ path: await project({ ...venv("3.13.0", { a: ["1.0"], b: ["1.0", "a<2"] }), "requirements.txt": "a\nb\n" }) });
  assert.match(out, /Compatibility: CONFLICT: b 1\.0 needs a <2: upgrade b to 1\.5 together with it/);
  assert.match(out, /\| ❌ Yes: b 1\.0 needs a \\<2/);
});
test("Python: falls back to the smaller step when that one fits", async () => {
  net("PyPI", { a: { "1.0": {}, "1.1": {}, "2.0": {} }, b: { "1.0": { needs: { a: "<2" } } } }, { "a@1.0": ["1.1", "2.0"], "a@1.1": ["2.0"] });
  const out = await scanDependencies({ path: await project({ ...venv("3.13.0", { a: ["1.0"], b: ["1.0", "a<2"] }), "requirements.txt": "a\nb\n" }) });
  assert.match(out, /first upgrade to 1\.1 \(1 known issue\(s\) left, same release line\)\n {2}Compatibility: no conflicts[^]*Later: upgrade to 2\.0[^\n]*b has no newer version yet[^]*Fix: [^\n]*"a==1\.1"/);
});
test("Python: own limit, missing requirement and Python version are seen", async () => {
  net("PyPI", { a: { "1.0": {}, "2.0": { needs: { c: ">=3" }, python: ">=3.10" } }, c: { "2.0": {} } }, { "a@1.0": ["2.0"] });
  const out = await scanDependencies({ path: await project({ ...venv("3.9.1", { a: ["1.0"], c: ["2.0"] }), "requirements.txt": "a<2\nc\n" }) });
  assert.match(out, /requirements\.txt only allows a<2: change that limit first/);
  assert.match(out, /it needs c >=3, but 2\.0 is installed/);
  assert.match(out, /it needs Python >=3\.10, but \.venv has 3\.9\.1/);
});
test("two upgrades that need each other fit when judged together", async () => {
  net("PyPI", { a: { "1.0": {}, "2.0": { needs: { b: ">=2" } } }, b: { "1.0": { needs: { a: "<2" } }, "2.0": { needs: { a: ">=2" } } } }, { "a@1.0": ["2.0"], "b@1.0": ["2.0"] });
  const out = await scanDependencies({ path: await project({ ...venv("3.13", { a: ["1.0", ""], b: ["1.0", "a<2"] }), "requirements.txt": "a\nb\n" }) });
  assert.ok(!out.includes("CONFLICT"), out);
});
const npm = (root: Record<string, string>, pkgs: Record<string, any>) => J({ lockfileVersion: 3, packages: { "": { dependencies: root }, ...Object.fromEntries(Object.entries(pkgs).map(([n, p]) => [`node_modules/${n}`, p])) } });
test("npm: strict parents keep the old copy, peers conflict, missing versions are caught", async () => {
  net("npm", { a: { "1.0.0": {}, "2.0.0": {} }, p: { "1.0.0": { needs: { a: "^1.0.0" } } }, q: { "1.0.0": { peers: { a: "^1.0.0" } } }, z: { "1.0.0": {} } }, { "a@1.0.0": ["2.0.0"], "z@1.0.0": ["1.0.1"] });
  const lock = npm({ p: "1", q: "1", z: "1" }, { p: { version: "1.0.0", dependencies: { a: "^1.0.0" } }, a: { version: "1.0.0" }, z: { version: "1.0.0" } });
  const out = await scanDependencies({ path: await project({ "package-lock.json": lock }) });
  assert.match(out, /would not reach every copy: p 1\.0\.0 needs \^1\.0\.0 and keeps its own old copy/);
  assert.match(out, /version 1\.0\.1 is not published on npm/);
  const peers = npm({ a: "1", q: "1" }, { a: { version: "1.0.0" }, q: { version: "1.0.0", peerDependencies: { a: "^1.0.0" } } });
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": peers }) }), /CONFLICT: q 1\.0\.0 needs a \^1\.0\.0/);
  assert.match(await checkPackage({ ecosystem: "npm", name: "a", version: "2.0.0", path: await project({ "package-lock.json": peers }) }), /^CAUTION[^]*now 1\.0\.0\): CONFLICT/);
});
test("without an environment or a usage graph the answer is 'not checked'", async () => {
  net("PyPI", { a: { "1.0": {}, "2.0": {} } }, { "a@1.0": ["2.0"] });
  assert.match(await scanDependencies({ path: await project({ "requirements.txt": "a==1.0\n" }) }), /❔ Not checked: only compared with what requirements\.txt lists/);
  process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-"));
  net("npm", { a: { "2.0.0": {} } }, { "a@1.0.0": ["2.0.0"] });
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": J({ lockfileVersion: 1, dependencies: { a: { version: "1.0.0" } } }) }) }), /❔ Not checked: package-lock\.json does not show/);
});
test("a registry outage gives 'not checked', not 'fits'", async () => {
  net("npm", {}, { "a@1.0.0": ["2.0.0"] });
  const inner = globalThis.fetch;
  globalThis.fetch = (async (u: string, i: any) => (String(u).includes("npmjs") ? new Response("", { status: 503 }) : inner(u, i))) as typeof fetch;
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": npm({ a: "1" }, { a: { version: "1.0.0" } }) }) }), /❔ Not checked/);
});

const soon = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
test("accepted risks: hidden from the count, never from view, and they end", async () => {
  net("npm", { a: { "2.0.0": {} } }, { "a@1.0.0": ["2.0.0"] });
  const path = await project({ "package-lock.json": npm({ a: "1" }, { a: { version: "1.0.0" } }), "s.py": 'password = "Zk4qPw9sXr2m"\n' });
  const id = /secret-[0-9a-f]{8}/.exec(await scanSecretsTool({ path }))![0];
  await acceptRisk({ path, id: "CVE-1-a", where: "a", reason: "feature not used", until: soon });
  await acceptRisk({ path, id, reason: "test user only", until: soon });
  assert.match(await scanDependencies({ path }), /^CLEAN[^\n]*besides 1 accepted[^]*Accepted risks:[^]*feature not used/);
  assert.match(await scanSecretsTool({ path }), /^NONE FOUND[^\n]*besides 1 accepted[^]*test user only/);
  net("npm", { a: { "2.0.0": {} } }, { "a@1.0.0": ["2.0.0"] }, ["CVE-1-a"]);
  process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-"));
  assert.match(await scanDependencies({ path }), /^VULNERABLE[^]*FIX NOW/);
  await assert.rejects(acceptRisk({ path, id: "CVE-1", reason: "long enough", until: "2099-01-01" }), /more than a year/);
  const doc = JSON.parse(await readFile(join(path, ".repoguard.json"), "utf8"));
  doc.accepted[1].until = "2020-01-01";
  await writeFile(join(path, ".repoguard.json"), J(doc));
  assert.match(await scanSecretsTool({ path }), /^FOUND: 1[^]*ended on 2020-01-01, so it counts again/);
  await writeFile(join(path, ".repoguard.json"), "{oops");
  assert.match(await scanSecretsTool({ path }), /^FOUND: 1[^]*nothing is accepted/);
});

async function fakeTrivy(report: unknown) {
  const p = join(await mkdtemp(join(tmpdir(), "rg-trivy-")), "trivy");
  await writeFile(p, `#!/bin/sh\nif [ "$1" = version ]; then echo '{"Version":"0.77.0"}'; else cat <<'X'\n${J(report)}\nX\nfi\n`); await chmod(p, 0o755);
  process.env.REPOGUARD_TRIVY = p; process.env.DOCKER_HOST = "unix:///nonexistent";
}
const IMAGE = { SchemaVersion: 2, Metadata: { OS: { Family: "debian", Name: "11.2", EOSL: true } }, Results: [
  { Target: "x (debian)", Class: "os-pkgs", Vulnerabilities: [{ VulnerabilityID: "CVE-1-ssl", PkgName: "openssl", InstalledVersion: "1", FixedVersion: "2", Severity: "CRITICAL", Title: "a | b" }, { VulnerabilityID: "CVE-1-nofix", PkgName: "zlib", InstalledVersion: "1", Severity: "LOW" }] },
  { Target: "Python", Class: "lang-pkgs", Vulnerabilities: [{ VulnerabilityID: "CVE-1-dj", PkgName: "Django", InstalledVersion: "5.2.17", FixedVersion: "5.2.20", Severity: "HIGH" }] }] };
test("an uninstalled requirement is checked as a new install would get it, limits included", async () => {
  const file = (yanked = false, requires_python?: string) => [{ yanked, requires_python }];
  net("PyPI", { pdf: { "6.1": {}, "7.2": {} } }, { "pdf@6.1": ["7.2"] });
  const inner = globalThis.fetch;
  globalThis.fetch = (async (u: string, i: any) => (String(u).endsWith("/pypi/pdf/json") ? new Response(J({ info: { version: "7.2" }, releases: { "5.0": file(), "6.1": file(), "6.2": file(true), "6.3": file(false, ">=3.99"), "6.4rc1": file(), "7.2": file() } })) : inner(u, i))) as typeof fetch;
  const path = await project({ ...venv("3.13", { a: ["1.0"] }), "requirements.txt": "pdf>=5,<7\n" });
  const out = await scanDependencies({ path });
  assert.match(out, /pdf 6\.1 \(new install\) \|[^\n]*→ 7\.2 \(major\) \| ⚠️ Your own limit: requirements\.txt only allows pdf\\>=5,\\<7/);
  await fakeTrivy({ SchemaVersion: 2, Results: [{ Target: "Python", Class: "lang-pkgs", Vulnerabilities: [
    { VulnerabilityID: "CVE-1-p", PkgName: "pdf", InstalledVersion: "6.0", FixedVersion: "7.2", Severity: "HIGH", PkgPath: "x/METADATA" }, { VulnerabilityID: "CVE-1-q", PkgName: "setuptools", InstalledVersion: "70", FixedVersion: "78", Severity: "HIGH" }] }] });
  const full = await fullCheck({ path, image: "shop:latest" });
  assert.match(full, /pdf 6\.0 in the image \|[^\n]*→ 7\.2, then rebuild \| ⚠️ Your own limit/);
  assert.match(full, /🟡 REVIEW \| setuptools 70 in the image[^\n]*Update pip/);
});
test("sensitive files that COPY . takes into an image", async () => {
  for (const [rules, name, want] of [[".env", ".env", true], [".env.*", ".env", false], ["**/.git", ".git", true], ["*\n!.env", ".env", false], ["/.git/", ".git", true], ["# .git", ".git", false], ["**", ".git", true]] as const) assert.equal(dockerIgnores(rules, name), want, `${rules} ${name}`);
  await fakeTrivy({ SchemaVersion: 2 });
  const path = await project({ Dockerfile: "FROM x\nCOPY --chown=a:b . .\n", ".dockerignore": ".env\n", ".env": "", ".env.prod": "", ".env.example": "", ".git/HEAD": "" });
  const out = await scanConfig({ path });
  assert.match(out, /^MISCONFIGURED: 2[^]*🔴 FIX SOON[^\n]*\.env\.prod is copied[^]*🟠 PLAN[^\n]*\.git is copied[^\n]*Add \.git to \.dockerignore/);
  assert.match(await scanConfig({ path: await project({ Dockerfile: "FROM x\nCOPY --from=y . .\nCOPY src /app\n", ".env": "" }) }), /^CLEAN/);
});
test("Docker image scan", async () => {
  net("npm", {}, {});
  await fakeTrivy(IMAGE);
  const out = await scanImage({ image: "shop:latest" });
  assert.match(out, /^VULNERABLE: 3 issue\(s\) in 3 packages of image shop:latest, 2 package\(s\) have a fix/);
  assert.match(out, /debian 11\.2, which no longer gets security updates/);
  assert.match(out, /🔴 FIX SOON \| openssl 1 \| system/);
  assert.match(out, /🟡 REVIEW \| Django 5\.2\.17 \| app \|[^\n]*bundled inside pip/);
  await assert.rejects(scanImage({ image: "--config=x" }), /not a valid image name/);
  await fakeTrivy({ SchemaVersion: 2 });
  assert.match(await scanImage({ image: "shop:latest" }), /^NOT CHECKED: Trivy recognized no system/);
  await fakeTrivy({ SchemaVersion: 2, Metadata: { OS: { Family: "debian", Name: "13" } } });
  assert.match(await scanImage({ image: "shop:latest" }), /^CLEAN/);
});
test("full check: one overview, one ordered list, failures stay visible", async () => {
  net("npm", { a: { "2.0.0": {} } }, { "a@1.0.0": ["2.0.0"] });
  const path = await project({ "package-lock.json": npm({ a: "1" }, { a: { version: "1.0.0" } }), "tests/x.py": 'password = "Zk4qPw9sXr2m"\n' });
  const out = await fullCheck({ path, history: false });
  assert.match(out, /^ISSUES FOUND: 2 item\(s\), none urgent; configuration not fully checked/);
  assert.match(out, /\| 🟠 \| Dependencies \|[^]*\| 🟡 \| Secrets \| REVIEW[^]*\| ➖ \| Outdated software[^]*\| ⚪ \| Configuration \| CHECK FAILED/);
  assert.match(out, /\| 1 \| 🟠 PLAN \| a 1\.0\.0 \|[^\n]*→ 2\.0\.0 \(major\) \| ✅ No \|\n\| 2 \| 🟡 REVIEW \|/);
  assert.match(out, /1\. npm install a@2\.0\.0/);
  await fakeTrivy(IMAGE);
  assert.match(await fullCheck({ path, history: false, image: "shop:latest" }), /^ACTION NEEDED[^]*Docker image[^]*Rebuild on the newest base image[^]*Good to know[^]*1 issue\(s\) in 1 packages have no fix yet/);
  assert.match(await fullCheck({ path, history: true }), /⚪ \| Secrets \| CHECK FAILED/);
  await fakeTrivy({ SchemaVersion: 2 });
  assert.match(await fullCheck({ path: await project({}) }), /^NOTHING TO CHECK/);
  assert.match(await fullCheck({ path: await project({ "notes.txt": "hello" }) }), /^ALL CLEAR for secrets; nothing to check for dependencies, [^]*copied into the project by hand/);
});
test("a repeated secret is one row in the to-do list", async () => {
  net("npm", {}, {});
  await fakeTrivy({ SchemaVersion: 2 });
  const line = 'password = "Zk4qPw9sXr2m"\n';
  const out = await fullCheck({ path: await project({ "a.py": line, "b.py": line, "tests/x.py": `${line}\n${line.replace("Zk", "Yk")}` }) });
  assert.match(out, /ACTION NEEDED: 1 urgent of 2/);
  assert.match(out, /a\.py:1 and 1 more place\(s\), same value/);
  assert.match(out, /tests\/x\.py \(2 places\)/);
});
test("outside text cannot break out of a table", () => {
  assert.equal(cell("a | ![x](http://e) <img>\nb"), "a \\| !\\[x\\](http://e) \\<img\\> b");
});
test("Alpine image: end of life, fixes and what Alpine does not publish", async () => {
  net("npm", {}, {});
  const os = (Name: string, EOSL?: boolean) => ({ OS: { Family: "alpine", Name, ...(EOSL ? { EOSL } : {}) } });
  await fakeTrivy({ SchemaVersion: 2, Metadata: os("3.16.5", true), Results: [{ Target: "x (alpine 3.16.5)", Class: "os-pkgs", Vulnerabilities: [{ VulnerabilityID: "CVE-1-m", PkgName: "musl", InstalledVersion: "1.2.3-r4", FixedVersion: "1.2.3-r6", Severity: "HIGH" }] }] });
  assert.match(await scanImage({ image: "shop:alpine" }), /^VULNERABLE: 1[^]*system alpine 3\.16\.5, which no longer gets security updates[^]*Alpine only publishes[^]*musl 1\.2\.3-r4 \| system[^\n]*1\.2\.3-r6/);
  await fakeTrivy({ SchemaVersion: 2, Metadata: os("3.16.5", true) });
  assert.match(await scanImage({ image: "shop:alpine" }), /^END OF LIFE/);
  await fakeTrivy({ SchemaVersion: 2, Metadata: os("3.25.0") });
  assert.match(await scanImage({ image: "shop:alpine" }), /^CLEAN[^]*Alpine only publishes/);
});
