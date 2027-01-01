import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, test } from "node:test";
import { scanLicenses } from "../src/inventory.ts";
import { collectDeps } from "../src/lockfiles.ts";
import { scanDependencies } from "../src/tools.ts";

const J = JSON.stringify;
async function project(files: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), "rg-pulled-"));
  for (const [f, text] of Object.entries(files)) await writeFile(join(root, f), text);
  return root;
}
beforeEach(async () => { process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-")); process.env.REPOGUARD_TRIVY = "/nonexistent/trivy"; delete process.env.REPOGUARD_PRIVATE_PACKAGES; });

/** `along` maps name@version to what comes along. Returns every package that OSV was asked about. */
function net(eco: string, along: Record<string, string[]>, bad: string[] = [], down = false): Set<string> {
  const asked = new Set<string>();
  globalThis.fetch = (async (url: string, init: any) => {
    const u = new URL(String(url)), reply = (x: unknown) => (x === undefined ? new Response("", { status: 404 }) : new Response(J(x)));
    if (u.pathname.endsWith("/querybatch")) return reply({ results: JSON.parse(init.body).queries.map((q: any) => { const id = `${q.package.name}@${q.version}`; asked.add(id); return bad.includes(id) ? { vulns: [{ id: "CVE-1", modified: "m" }] } : {}; }) });
    if (u.pathname.includes("/vulns/")) return reply({ id: "CVE-1", modified: "m", summary: "Flaw", database_specific: { severity: "HIGH" }, affected: bad.map((b) => ({ package: { ecosystem: eco, name: b.split("@")[0] }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "9.0" }] }] })) });
    if (u.host === "www.cisa.gov") return reply({ vulnerabilities: [{ cveID: "x" }] });
    if (u.host === "api.first.org") return reply({ data: [] });
    if (u.host === "api.deps.dev") {
      if (down) return new Response("", { status: 400 });
      const m = /packages\/([^/]+)\/versions\/([^/]+):dependencies$/.exec(u.pathname), list = m && along[`${decodeURIComponent(m[1]!)}@${decodeURIComponent(m[2]!)}`];
      return reply(list ? { nodes: [{ relation: "SELF" }, ...list.map((l) => ({ relation: "INDIRECT", versionKey: { name: l.split("@")[0], version: l.split("@")[1] } }))] } : undefined);
    }
    return reply(undefined);
  }) as typeof fetch;
  return asked;
}
const dep = (name: string, version = "1.0", more = "") => { const [g, a] = name.split(":"); return `<dependency>${more}<groupId>${g}</groupId><artifactId>${a}</artifactId>${version && `<version>${version}</version>`}</dependency>`; };
const pom = (deps: string, managed = "") => `<project>${managed && `<dependencyManagement><dependencies>${managed}</dependencies></dependencyManagement>`}<dependencies>${deps}</dependencies></project>`;

test("Maven: what a package pulls in is checked, and the result stays incomplete", async () => {
  net("Maven", { "g:a@1.0": ["x:log@2.0", "x:ok@1.0"] }, ["x:log@2.0"]);
  const out = await scanDependencies({ path: await project({ "pom.xml": pom(dep("g:a")) }) });
  assert.match(out, /VULNERABLE: 1 issue\(s\) in 1 of 3 packages \(and part/);
  assert.match(out, /From: pom\.xml, pulled in by g:a/);
  assert.match(out, /Fix: upgrade g:a, or set x:log to 9\.0 under dependencyManagement in pom\.xml/);
  assert.match(out, /Maven can choose other versions/);
});
test("Maven: exclusions, managed versions and packages listed by the project are respected", async () => {
  const asked = net("Maven", { "g:a@1.0": ["x:out@1.0", "y:any@1.0", "x:set@1.0", "g:b@0.1"] });
  const exclusions = "<exclusions><exclusion><groupId>x</groupId><artifactId>out</artifactId></exclusion><exclusion><groupId>y</groupId><artifactId>*</artifactId></exclusion></exclusions>";
  await scanDependencies({ path: await project({ "pom.xml": pom(dep("g:a", "1.0", exclusions) + dep("g:b", "2.0"), dep("x:set", "3.0")) }) });
  assert.deepEqual([...asked].sort(), ["g:a@1.0", "g:b@2.0", "x:set@3.0"]);
});
test("Maven: a failed or missing lookup is named, and never looks clean", async () => {
  net("Maven", { "g:a@1.0": ["x:ok@1.0"] });
  assert.match(await scanDependencies({ path: await project({ "pom.xml": pom(dep("g:a") + dep("g:new")) }) }), /INCOMPLETE[^]*not \(fully\) known for g:new/);
  process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-"));
  net("Maven", {}, [], true);
  assert.match(await scanDependencies({ path: await project({ "pom.xml": pom(dep("g:a")) }) }), /INCOMPLETE[^]*what they pull in could not be looked up/);
});
test("Python: the strictest version wins, listed packages keep their own, private names stay here", async () => {
  process.env.REPOGUARD_PRIVATE_PACKAGES = "own-*";
  const asked = net("PyPI", { "a@1.0": ["Dep.X@3.0", "listed@9.0", "own-lib@1.0"], "b@1.0": ["dep-x@2.0"] }, ["dep-x@2.0"]);
  const out = await scanDependencies({ path: await project({ "requirements.txt": "a==1.0\nb==1.0\nlisted==1.0\n" }) });
  assert.deepEqual([...asked].filter((a) => !a.endsWith("@9.0")).sort(), ["Dep.X@2.0", "a@1.0", "b@1.0", "listed@1.0"].sort());
  assert.match(out, /your install can have other versions/);
});
test("pylock.toml: private sources are withheld", async () => {
  const text = `lock-version = "1.0"\nrequires-python = ">=3.10"\n[[packages]]\nname = "a"\nversion = "1.0"\nindex = "https://pypi.org/simple"\ndependencies = [{ name = "b" }]\n[[packages]]\nname = "b"\nversion = "2.0"\nwheels = [{ url = "https://files.pythonhosted.org/b.whl" }]\n[[packages]]\nname = "own"\nversion = "1.0"\nindex = "https://pypi.acme.com/simple"\n[[packages]]\nname = "gitty"\nversion = "1.0"\nvcs = { type = "git", url = "https://github.com/x/y" }\n[[packages]]\nname = "here"\ndirectory = { path = "." }\n`;
  for (const name of ["pylock.toml", "pylock.dev.toml"]) {
    const r = await collectDeps(await project({ [name]: text }));
    assert.deepEqual(r.deps.map((d) => `${d.name}@${d.version}`), ["a@1.0", "b@2.0"]);
    assert.deepEqual(r.deps[1]!.origins[0]!.usedBy, [{ name: "a", version: "1.0" }]);
    assert.match(r.gaps[0]!.reason, /^3 package\(s\) from a private/);
    assert.equal(r.pythons.get(name), "3.10");
  }
  assert.equal((await collectDeps(await project({ "pylock.toml": "lock-version = \"1.0\"\n", "pyproject.toml": '[project]\ndependencies=["a"]\n' }))).gaps.length, 0);
});
test("renv.lock: the address of a repository decides, and unknown licenses are not reported as missing", async () => {
  const P = (Package: string, more: object) => ({ [Package]: { Package, Version: "1.7-3", Source: "Repository", ...more } });
  const lock = (URL: string) => J({ R: { Version: "4.4.0", Repositories: [{ Name: "CRAN", URL }] }, Packages: { ...P("pub", { Repository: "CRAN", Requirements: ["R", "bio"] }), ...P("bio", { Source: "Bioconductor" }), ...P("hub", { Source: "GitHub" }), ...P("own", { Repository: "https://r.acme.com" }) } });
  const names = async (url: string) => (await collectDeps(await project({ "renv.lock": lock(url) }))).deps.map((d) => `${d.ecosystem}:${d.name}@${d.version}`);
  assert.deepEqual(await names("https://cloud.r-project.org"), ["CRAN:pub@1.7-3", "Bioconductor:bio@1.7-3"]);
  assert.deepEqual(await names("https://r.acme.com"), ["Bioconductor:bio@1.7-3"]);
  assert.match(await scanLicenses({ path: await project({ "renv.lock": lock("https://cloud.r-project.org") }) }), /^INCOMPLETE[^]*Could not be looked up: (pub, bio|bio, pub)/);
});
