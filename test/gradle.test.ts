import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { beforeEach, test } from "node:test";
import { collectDeps } from "../src/lockfiles.ts";
import { scanDependencies } from "../src/tools.ts";
import { compareVersions, isPrerelease } from "../src/versions.ts";

async function project(files: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), "rg-gradle-"));
  for (const [f, text] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), text); }
  return root;
}
beforeEach(async () => { process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-")); process.env.REPOGUARD_TRIVY = "/nonexistent/trivy"; delete process.env.REPOGUARD_PRIVATE_PACKAGES; });

/** `needs` maps name@version to what that version asks for, "!x:y" = without x:y. */
function net(needs: Record<string, string[]>, bad: string[] = [], poms: Record<string, string> = {}): Set<string> {
  const asked = new Set<string>();
  globalThis.fetch = (async (url: string, init: any) => {
    const u = new URL(String(url)), reply = (x: unknown) => (x === undefined ? new Response("", { status: 404 }) : new Response(JSON.stringify(x)));
    if (u.pathname.endsWith("/querybatch")) return reply({ results: JSON.parse(init.body).queries.map((q: any) => { const id = `${q.package.name}@${q.version}`; asked.add(id); return bad.includes(id) ? { vulns: [{ id: "CVE-1", modified: "m" }] } : {}; }) });
    if (u.pathname.includes("/vulns/")) return reply({ id: "CVE-1", modified: "m", summary: "Flaw", database_specific: { severity: "HIGH" }, affected: bad.map((b) => ({ package: { ecosystem: "Maven", name: b.split("@")[0] }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "9.0" }] }] })) });
    if (u.host === "www.cisa.gov") return reply({ vulnerabilities: [{ cveID: "x" }] });
    if (u.host === "api.first.org") return reply({ data: [] });
    if (u.host === "api.deps.dev") {
      const m = /packages\/([^/]+)\/versions\/([^/]+):requirements$/.exec(u.pathname), list = m && needs[`${decodeURIComponent(m[1]!)}@${decodeURIComponent(m[2]!)}`];
      return reply(list ? { maven: { dependencies: list.map((l) => { const [id, ...out] = l.split("!"), [n, v] = id!.split("@"); return { resolvedName: n, resolvedVersion: v, resolvedScope: "compile", resolvedOptional: "false", exclusions: out, origin: "" }; }) } } : undefined);
    }
    const pom = poms[u.pathname.split("/").at(-1)!];
    return /^(repo\.maven\.apache\.org|dl\.google\.com)$/.test(u.host) && pom ? new Response(pom) : reply(undefined);
  }) as typeof fetch;
  return asked;
}
const wanted = (asked: Set<string>) => [...asked].filter((a) => !a.endsWith("@9.0")).sort();
const bom = (versions: Record<string, string>, props = "") => `<project><properties>${props}</properties><dependencyManagement><dependencies>${Object.entries(versions).map(([n, v]) => `<dependency><groupId>${n.split(":")[0]}</groupId><artifactId>${n.split(":")[1]}</artifactId><version>${v}</version></dependency>`).join("")}</dependencies></dependencyManagement></project>`;

test("Gradle: the ways in which a package can be written down", async () => {
  const { deps, gaps } = await collectDeps(await project({
    "gradle.properties": "propVersion=1.1\n",
    "settings.gradle": "include 'app'",
    "gradle/libs.versions.toml": '[versions]\nv = "1.2"\n[libraries]\nmy-lib = { module = "c:lib", version.ref = "v" }\nother_one = "c:other:1.3"\n[bundles]\nboth = ["my-lib", "other_one"]\n',
    "build.gradle": "ext.versions = [ a: '1.4', nested: [b: '1.5'] ]\next { old = '1.6' }\nsubprojects { dependencies { api 'up:from:1.7' } }",
    "app/build.gradle": `def own = "1.8"
dependencies {
  // implementation 'no:comment:1.0'
  implementation 'a:plain:1.0', 'a:second:1.0'
  api("a:own:$own") { exclude group: 'x' }
  implementation "a:prop:\${propVersion}"
  implementation "a:listed:\${versions.a}"; implementation 'a:nested:' + versions.nested.b
  runtimeOnly group: 'a', name: 'map', version: rootProject.ext.old
  implementation libs.bundles.both
  testImplementation "a:tested:1.0@aar"
  implementation project(':core')
  implementation files('x.jar')
  implementation something.unknown
  implementation 'a:open:+'
}`,
  }));
  assert.deepEqual(deps.filter((d) => d.origins.some((o) => o.file.startsWith("app/"))).map((d) => `${d.name}@${d.version}${d.dev ? " dev" : ""}`).sort(), ["a:listed@1.4", "a:map@1.6", "a:nested@1.5", "a:own@1.8", "a:plain@1.0", "a:prop@1.1", "a:second@1.0", "a:tested@1.0 dev", "c:lib@1.2", "c:other@1.3", "up:from@1.7"]);
  const text = gaps.map((g) => g.reason).join("\n");
  assert.match(text, /a:open: version is not exact/);
  assert.match(text, /could not be read: something\.unknown/);
  assert.match(text, /no gradle\.lockfile/);
});
test("Gradle: Kotlin build files, values in buildSrc and a build without packages of others", async () => {
  const { deps, gaps } = await collectDeps(await project({
    "settings.gradle.kts": "", "buildSrc/src/main/kotlin/Deps.kt": 'object Versions { const val core = "2.0" }\nobject Libs { const val core = "k:core:${Versions.core}" }',
    "build.gradle.kts": 'plugins { kotlin("jvm") version "1.9.0" }\nval x by extra("3.0")\ndependencies {\n  implementation(Libs.core)\n  implementation("k:x:$x")\n  "custom"("k:custom:1.0")\n  implementation(kotlin("reflect"))\n}',
    "only/build.gradle.kts": 'dependencies { implementation(project(":a")) }',
  }));
  assert.deepEqual(deps.map((d) => `${d.name}@${d.version}`).sort(), ["k:core@2.0", "k:custom@1.0", "k:x@3.0", "org.jetbrains.kotlin:kotlin-reflect@1.9.0", "org.jetbrains.kotlin:kotlin-stdlib@1.9.0"]);
  assert.deepEqual([...new Set(gaps.map((g) => g.file))], ["build.gradle.kts"]);
});
test("Gradle: the highest version wins, also over the one in the build file", async () => {
  const asked = net({ "g:a@1.0": ["x:low@1.0", "g:b@2.0"], "g:b@1.0": ["x:gone@1.0"], "g:b@2.0": ["x:low@1.5"], "x:low@1.0": ["x:old@1.0"], "x:low@1.5": [] }, ["x:low@1.5"]);
  const out = await scanDependencies({ path: await project({ "build.gradle": "dependencies {\n implementation 'g:a:1.0'\n implementation 'g:b:1.0'\n}" }) });
  assert.deepEqual(wanted(asked), ["g:a@1.0", "g:b@2.0", "x:low@1.5"]);
  assert.match(out, /VULNERABLE/); assert.match(out, /Gradle can choose other versions/);
  assert.match(out, /upgrade g:a, or add constraints \{ implementation\("x:low:9\.0"\) \} to the dependencies in build\.gradle/);
});
test("Gradle: force, constraints, strictly and exclusions", async () => {
  const asked = net({ "g:a@1.0": ["x:forced@5.0", "x:raised@1.0", "x:strict@5.0", "x:out@1.0", "x:half@1.0", "x:none@1.0"], "g:b@1.0": ["x:half@1.0"], "x:half@1.0": [], "x:forced@4.0": [], "x:raised@2.0": [], "x:strict@1.0": [] });
  await scanDependencies({ path: await project({ "build.gradle.kts": `dependencies {
  implementation("g:a:1.0") { exclude(group = "x", module = "out"); exclude(module = "half") }
  implementation("g:b:1.0")
  implementation("x:strict") { version { strictly("1.0") } }
  constraints { implementation("x:raised:2.0") }
}
configurations.all { exclude(group = "x", module = "none"); resolutionStrategy { force("x:forced:4.0") } }` }) });
  assert.deepEqual(wanted(asked), ["g:a@1.0", "g:b@1.0", "x:forced@4.0", "x:half@1.0", "x:raised@2.0", "x:strict@1.0"]);
});
test("Gradle: Spring Boot's versions are used, and the project can replace one", async () => {
  const asked = net({ "org.springframework.boot:starter@3.0": ["x:json@1.0", "x:web@9.9"], "x:json@1.1": [], "x:web@6.0": [] }, ["x:web@6.0"],
    { "spring-boot-dependencies-3.0.0.pom": bom({ "org.springframework.boot:starter": "3.0", "x:json": "${json.version}", "x:web": "6.0" }, "<json.version>1.0</json.version>") });
  const out = await scanDependencies({ path: await project({ "build.gradle": "plugins {\n  id 'java'\n  id 'org.springframework.boot' version '3.0.0'\n  id 'io.spring.dependency-management' version '1.1.0'\n}\next['json.version'] = '1.1'\ndependencies {\n  implementation 'org.springframework.boot:starter'\n}" }) });
  assert.deepEqual(wanted(asked), ["org.springframework.boot:starter@3.0", "x:json@1.1", "x:web@6.0"]);
  assert.match(out, /upgrade org\.springframework\.boot:spring-boot-dependencies, or set x:web to 9\.0/);
});
test("Gradle: a platform gives a version, and a package asking for a higher one wins", async () => {
  const asked = net({ "x:a@1.0": ["x:b@3.0"], "x:b@3.0": [] }, [], { "b-1.pom": bom({ "x:a": "1.0", "x:b": "2.0" }) });
  const out = await scanDependencies({ path: await project({ "build.gradle": "def b = platform('q:b:1')\ndependencies {\n  implementation b\n  implementation 'x:a'\n  implementation 'x:nowhere'\n}" }) });
  assert.deepEqual(wanted(asked), ["x:a@1.0", "x:b@3.0"]);
  assert.match(out, /INCOMPLETE[^]*x:nowhere: no version found in the build files/);
});
test("packages.config: everything NuGet installed is checked, and that is complete", async () => {
  const files = { "Old.csproj": '<Project><Reference Include="Newtonsoft.Json"><HintPath>..</HintPath></Reference></Project>', "packages.config": '<?xml version="1.0"?>\n<packages>\n  <!-- <package id="No" version="1.0.0" /> -->\n  <package id="Newtonsoft.Json" version="12.0.1" targetFramework="net472" />\n  <package version="1.0.0" id="StyleCop" developmentDependency="true" />\n</packages>' };
  const { deps, gaps } = await collectDeps(await project(files));
  assert.deepEqual(deps.map((d) => [d.name, d.version, !!d.dev]), [["Newtonsoft.Json", "12.0.1", false], ["StyleCop", "1.0.0", true]]);
  assert.deepEqual(gaps, []);
  net({}, ["Newtonsoft.Json@12.0.1"]);
});
test("CocoaPods and Conan: packages are read, and names of your own are not looked up", async () => {
  const pods = await collectDeps(await project({ "Podfile.lock": 'PODS:\n  - Firebase/Core (8.0.0):\n    - Firebase/CoreOnly\n    - GoogleUtil (~> 7.0)\n  - Firebase/CoreOnly (8.0.0)\n  - GoogleUtil (7.1.0)\n  - Mine (1.0)\n  - Shared (2.0)\n\nDEPENDENCIES:\n  - Firebase/Core\n  - Mine (from `../Mine`)\n  - Shared\n\nSPEC REPOS:\n  trunk:\n    - Firebase\n    - GoogleUtil\n  "https://git.example.com/specs.git":\n    - Shared\n\nEXTERNAL SOURCES:\n  Mine:\n    :path: "../Mine"\n\nCOCOAPODS: 1.15.2\n' }));
  assert.deepEqual(pods.deps.map((d) => [d.ecosystem, d.name, d.version, d.origins[0]!.via ?? []]), [["CocoaPods", "Firebase", "8.0.0", []], ["CocoaPods", "GoogleUtil", "7.1.0", ["Firebase"]]]);
  assert.match(pods.gaps.map((g) => g.reason).join("\n"), /few public reports[^]*2 package\(s\) from a private/);
  const conan = await collectDeps(await project({
    "a/conan.lock": '{"version":"0.5","requires":["zlib/1.2.11#rev%1.0","own/1.0@company/stable#r"],"build_requires":["cmake/3.25.0"]}', "a/conanfile.txt": "[requires]\nzlib/1.2.11\n", "a/conanfile.py": "",
    "b/conan.lock": '{"graph_lock":{"nodes":{"0":{"requires":["1"]},"1":{"ref":"openssl/3.0.0#r","requires":["2"]},"2":{"ref":"bzip2/1.0.8"}}}}',
    "c/conanfile.txt": "[requires]\nfmt/9.1.0 # text\nboost/[>=1.80]\n[generators]\nCMakeDeps\n",
  }));
  assert.deepEqual(conan.deps.map((d) => `${d.origins[0]!.file} ${d.name}@${d.version}${d.dev ? " dev" : ""}${d.origins[0]!.via ? " via " + d.origins[0]!.via : ""}`), ["a/conan.lock zlib@1.2.11", "a/conan.lock cmake@3.25.0 dev", "b/conan.lock openssl@3.0.0", "b/conan.lock bzip2@1.0.8 via openssl", "c/conanfile.txt fmt@9.1.0"]);
  assert.equal(conan.gaps.filter((g) => /often not tied to a package/.test(g.reason)).length, 3);
});
/** OSV answers for the source code of zlib, and vcpkg has four packages at this moment in its history. */
const MOMENT = "a".repeat(40);
function native() {
  const asked: string[] = [], ports: Record<string, unknown> = {
    app: { dependencies: [] }, curl: { dependencies: ["zlib", { name: "vcpkg-cmake", host: true }], "default-features": ["ssl"], features: { ssl: { dependencies: ["openssl"] }, http2: { dependencies: ["nghttp2"] } } }, zlib: { dependencies: [] }, openssl: {}, nghttp2: {}, odd: {},
  };
  globalThis.fetch = (async (url: string, init: any) => {
    const u = new URL(String(url)), reply = (x: unknown) => (x === undefined ? new Response("", { status: 404 }) : new Response(JSON.stringify(x)));
    if (u.pathname.endsWith("/querybatch")) return reply({ results: JSON.parse(init.body).queries.map((q: any) => { asked.push(`${q.package.ecosystem} ${q.package.name} ${q.version}`); return q.package.name.endsWith("/zlib") && q.version === "1.2.11" ? { vulns: [{ id: "CVE-1", modified: "m" }] } : {}; }) });
    if (u.pathname.includes("/vulns/")) return reply({ id: "CVE-1", modified: "m", summary: "Flaw", database_specific: { severity: "HIGH" }, affected: [{ ranges: [{ type: "GIT", repo: "https://github.com/other/thing", events: [], database_specific: { extracted_events: [{ range: [{ introduced: "0" }, { fixed: "7.7.7" }] }] } }, { type: "GIT", repo: "https://github.com/Madler/zlib.git", events: [{ introduced: "0" }], database_specific: { extracted_events: [{ range: [{ introduced: "0" }, { fixed: "v1.2.12" }] }, { range: [{ fixed: "b".repeat(40) }] }] } }] }] });
    if (u.host === "www.cisa.gov") return reply({ vulnerabilities: [{ cveID: "x" }] });
    if (u.host === "api.first.org") return reply({ data: [] });
    if (u.host === "raw.githubusercontent.com") {
      asked.push(u.pathname.split("/").slice(4).join("/"));
      if (u.pathname.endsWith("/versions/baseline.json")) return reply({ default: Object.fromEntries(Object.entries({ curl: "8.0.0", zlib: "1.2.11", openssl: "3.0.0", nghttp2: "1.50.0", odd: "1.0.0" }).map(([n, v]) => [n, { baseline: v, "port-version": 1 }])) });
      const [, name, file] = /\/ports\/([^/]+)\/(.+)$/.exec(u.pathname) ?? [];
      return file === "vcpkg.json" ? reply(ports[name!]) : name === "odd" ? new Response("vcpkg_from_github(\n  OUT_SOURCE_PATH S\n  REPO some/odd\n)") : reply(undefined);
    }
    return reply(undefined);
  }) as typeof fetch;
  return asked;
}
test("Conan: OSV is asked about the source code of a library, and the result is never called complete", async () => {
  const asked = native(), out = await scanDependencies({ path: await project({ "conan.lock": '{"requires":["zlib/1.2.11","unheard/1.0"]}' }) });
  assert.deepEqual(asked.filter((a) => /^\w+ http/.test(a)), ["GIT https://github.com/madler/zlib 1.2.11", "GIT https://github.com/madler/zlib 1.2.12"]);
  assert.ok(!asked.some((a) => a.includes("unheard")));
  assert.match(out, /VULNERABLE: 1 issue[^]*→ 1\.2\.12/); assert.match(out, /misses all advisories|second/); assert.doesNotMatch(out, /7\.7\.7/);
  native();
  assert.match(await scanDependencies({ path: await project({ "conan.lock": '{"requires":["zlib/1.3.1"]}' }) }), /INCOMPLETE[^]*often not tied to a package/);
});
test("vcpkg: the baseline decides the versions, and what comes along is checked too", async () => {
  const asked = native(), out = await scanDependencies({ path: await project({ "vcpkg.json": `{"name":"app","dependencies":["curl",{"name":"odd","version>=":"1.5.0#2"},"ours-x",{"name":"vcpkg-tool","host":true}],"overrides":[{"name":"openssl","version":"3.0.9"}],"builtin-baseline":"${MOMENT}"}`, "vcpkg-configuration.json": `{"default-registry":{"kind":"git","repository":"https://github.com/microsoft/vcpkg","baseline":"${MOMENT}"},"registries":[{"kind":"git","repository":"https://git.example.com/r","packages":["ours-*"]}]}` }) });
  assert.deepEqual(asked.filter((a) => /^GIT/.test(a) && !a.endsWith("1.2.12")).sort(), ["GIT https://github.com/curl/curl 8.0.0", "GIT https://github.com/madler/zlib 1.2.11", "GIT https://github.com/openssl/openssl 3.0.9", "GIT https://github.com/some/odd 1.5.0"]);
  assert.ok(!asked.some((a) => /ours|nghttp2|vcpkg-/.test(a)), "a package of your own, a feature that is off and building tools are not looked up");
  assert.match(out, /zlib 1\.2\.11[^]*pulled in by curl/); assert.match(out, /x-update-baseline/); assert.match(out, /part of the project was not checked/);
});
test("vcpkg: without a baseline only what the file sets is known, and a registry of your own stays private", async () => {
  const asked = native();
  const open = await collectDeps(await project({ "vcpkg.json": '{"dependencies":["zlib","curl"],"overrides":[{"name":"zlib","version-string":"1.2.11#3"}]}' }));
  assert.deepEqual(open.deps.map((d) => `${d.name}@${d.version}`), ["zlib@1.2.11"]);
  assert.match(open.gaps.map((g) => g.reason).join("\n"), /curl: no version, because there is no "builtin-baseline"/);
  const own = await scanDependencies({ path: await project({ "vcpkg.json": '{"dependencies":["zlib"]}', "vcpkg-configuration.json": `{"default-registry":{"kind":"git","repository":"https://git.example.com/r","baseline":"${MOMENT}"}}` }) });
  assert.deepEqual(asked, []); assert.doesNotMatch(own, /CLEAN/);
});
test("versions that end in a letter come after the one without", () => {
  for (const [a, b] of [["1.1.1l", "1.1.1"], ["1.1.1za", "1.1.1y"], ["3.0.0", "1.1.1y"], ["9e", "9d"], ["1.0", "1.0b"], ["1.0.0", "1.0.0-a"]] as const) assert.equal(compareVersions(a, b), 1, `${a} > ${b}`);
  assert.equal(isPrerelease("1.1.1l"), false); assert.equal(isPrerelease("1.0b"), true);
});
