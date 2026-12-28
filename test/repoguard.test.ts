import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { beforeEach, test } from "node:test";
import { badge } from "../src/badge.ts";
import { cvss3, fixedVersion, prioritise, severityOf } from "../src/intel.ts";
import { collectDeps } from "../src/lockfiles.ts";
import { findSecrets } from "../src/secrets.ts";
import { checkPackage, explainVulnerability, scanDependencies, scanSecretsTool } from "../src/tools.ts";
import { compareVersions } from "../src/versions.ts";

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "repoguard-"));
  for (const [f, text] of Object.entries(files)) {
    await mkdir(dirname(join(root, f)), { recursive: true });
    await writeFile(join(root, f), text);
  }
  return root;
}
const npmLock = (pkgs: Record<string, any>) => JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "app" }, ...pkgs } });
const lodash = { "node_modules/lodash": { version: "4.17.20", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz" } };

type Handler = (url: string, body: any) => unknown;
let sent: string[] = [];
function mock(handler: Handler) {
  sent = [];
  globalThis.fetch = (async (url: string, init: any) => {
    sent.push(`${url} ${init?.body ?? ""}`);
    const r = handler(String(url), init?.body && JSON.parse(init.body));
    return typeof r === "number" ? new Response("", { status: r }) : new Response(JSON.stringify(r));
  }) as typeof fetch;
}
const record = {
  id: "GHSA-x", modified: "m1", aliases: ["CVE-2021-1"], summary: "Command injection", database_specific: { severity: "HIGH" },
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
};
const world = (over: Partial<Record<"osv" | "kev" | "epss" | "vuln", unknown>> = {}): Handler => (url, body) => {
  if (url.endsWith("/querybatch")) return over.osv ?? { results: body.queries.map((q: any) => (q.package.name === "lodash" && q.version === "4.17.20" ? { vulns: [{ id: "GHSA-x", modified: "m1" }] } : {})) };
  if (url.includes("/vulns/")) return over.vuln ?? record;
  if (url.includes("cisa.gov")) return over.kev ?? { vulnerabilities: [{ cveID: "CVE-0000-0" }] };
  if (url.includes("first.org")) return over.epss ?? { data: [{ cve: "CVE-2021-1", epss: "0.02" }] };
  if (url.includes("registry.npmjs.org")) return {};
  return 404;
};
beforeEach(async () => { process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-")); process.env.REPOGUARD_TRIVY = "/nonexistent/trivy"; process.env.REPOGUARD_SEMGREP = "/nonexistent/semgrep"; });

test("finds a vulnerable package with severity, fix and verified upgrade", async () => {
  mock(world());
  const out = await scanDependencies({ path: await project({ "package-lock.json": npmLock(lodash) }) });
  assert.match(out, /^VULNERABLE: 1 issue/);
  assert.match(out, /\[PLAN\] GHSA-x \(CVE-2021-1\): Command injection/);
  assert.match(out, /upgrade to 4\.17\.21 \(re-checked/);
});
test("upgrade moves past a fix version that is itself vulnerable", async () => {
  const second = { ...record, id: "GHSA-y", modified: "m2", aliases: [], affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "4.17.21" }, { fixed: "5.0.1" }] }] }] };
  mock((url, body) => url.endsWith("/querybatch")
    ? { results: body.queries.map((q: any) => ({ "4.17.20": { vulns: [{ id: "GHSA-x", modified: "m1" }] }, "4.17.21": { vulns: [{ id: "GHSA-y", modified: "m2" }] } } as any)[q.version] ?? {}) }
    : url.endsWith("GHSA-y") ? second : world()(url, body));
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": npmLock(lodash) }) }), /upgrade to 5\.0\.1 \(re-checked: no known vulnerabilities, major version change\)/);
});
test("known exploited goes first", async () => {
  mock(world({ kev: { vulnerabilities: [{ cveID: "CVE-2021-1", dateAdded: "2021-01-01" }] } }));
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": npmLock(lodash) }) }), /\[FIX NOW\]/);
});
test("OSV outage is an error, never clean", async () => {
  mock(world({ osv: 503 }));
  const path = await project({ "package-lock.json": npmLock(lodash) });
  await assert.rejects(scanDependencies({ path }), /HTTP 503/);
});
test("short OSV answer is an error, never clean", async () => {
  mock(world({ osv: { results: [] } }));
  const path = await project({ "package-lock.json": npmLock(lodash) });
  await assert.rejects(scanDependencies({ path }), /incomplete batch/);
});
test("KEV and EPSS outages are reported as unknown", async () => {
  mock(world({ kev: 503, epss: 503 }));
  const out = await scanDependencies({ path: await project({ "package-lock.json": npmLock(lodash) }) });
  assert.match(out, /known-exploited status is UNKNOWN/);
  assert.match(out, /EPSS unknown/);
});
test("missing advisory details keep the finding", async () => {
  mock(world({ vuln: 503 }));
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": npmLock(lodash) }) }), /VULNERABLE[^]*\[REVIEW\] GHSA-x/);
});
test("follows OSV result pages", async () => {
  mock((url, body) => url.endsWith("/querybatch")
    ? { results: body.queries.map((q: any) => (q.version !== "4.17.20" ? {} : q.page_token ? { vulns: [{ id: "GHSA-x", modified: "m1" }] } : { next_page_token: "t" })) }
    : world()(url, body));
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": npmLock(lodash) }) }), /^VULNERABLE/);
});
test("a manifest without lockfile is not clean; a workspace member is covered", async () => {
  mock(world());
  const manifest = '{"dependencies":{"a":"^1.0.0"}}';
  assert.match(await scanDependencies({ path: await project({ "package.json": manifest }) }), /^NOT CHECKED/);
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": npmLock({ "node_modules/a": { version: "1.0.0" }, "packages/x": { version: "1.0.0" } }), "packages/x/package.json": manifest }) }), /^CLEAN/);
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": npmLock({ "node_modules/a": { version: "1.0.0" } }), "tools/x/package.json": manifest }) }), /^INCOMPLETE[^]*tools\/x\/package\.json: no lockfile/);
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": npmLock({ "node_modules/a": { version: "1.0.0" } }), "Podfile.lock": "x" }) }), /^INCOMPLETE/);
  assert.match(await scanDependencies({ path: await project({ "package-lock.json": "{oops" }) }), /^NOT CHECKED/);
});
test("private packages are never sent out", async () => {
  mock(world());
  process.env.REPOGUARD_PRIVATE_PACKAGES = "@acme/*";
  const path = await project({
    "package-lock.json": npmLock({ ...lodash, "node_modules/hidden-one": { version: "1.0.0", resolved: "https://npm.corp.local/hidden-one.tgz" }, "node_modules/@acme/hidden-two": { version: "1.0.0" } }),
    "py/requirements.txt": "--index-url https://pypi.corp.local/simple\nhidden-three==1.0\n",
  });
  const out = await scanDependencies({ path });
  await assert.rejects(checkPackage({ ecosystem: "npm", name: "@acme/hidden-two" }));
  delete process.env.REPOGUARD_PRIVATE_PACKAGES;
  assert.ok(!sent.join().includes("hidden"));
  assert.match(out, /2 package\(s\) from a private/);
});

const names = (d: { name: string; version: string }[]) => d.map((x) => `${x.name}@${x.version}`).sort();
const formats: [string, string, string[], number][] = [
  ["package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "1.0.0", dependencies: { b: { version: "2.0.0" } } }, al: { version: "npm:real@3.0.0" } } }), ["a@1.0.0", "b@2.0.0", "real@3.0.0"], 0],
  ["pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  '@s/a@1.2.3':\n    resolution: {integrity: x}\n  b@2.0.0(react@18.0.0):\n    resolution: {integrity: x}\n", ["@s/a@1.2.3", "b@2.0.0"], 0],
  ["yarn.lock", '# yarn lockfile v1\n\n"@s/a@^1.0.0", "@s/a@^1.1.0":\n  version "1.2.3"\n  resolved "https://registry.yarnpkg.com/x"\n\nb@^2.0.0:\n  version "2.0.1"\n', ["@s/a@1.2.3", "b@2.0.1"], 0],
  ["yarn.lock", '__metadata:\n  version: 8\n\n"b@npm:^2.0.0":\n  version: 2.0.1\n  resolution: "b@npm:2.0.1"\n\n"app@workspace:.":\n  version: 0.0.0\n  resolution: "app@workspace:."\n', ["b@2.0.1"], 0],
  ["requirements-dev.txt", "Django[argon2]==4.2.1 ; python_version > '3.8'  # why\nflask>=2\nx==1.0 \\\n  --hash=sha256:abc\n-r other.txt\n", ["Django@4.2.1", "x@1.0"], 2],
  ["uv.lock", '[[package]]\nname="app"\nversion="0.1"\nsource={editable="."}\n[[package]]\nname="idna"\nversion="3.1"\nsource={registry="https://pypi.org/simple"}\n', ["idna@3.1"], 0],
  ["Cargo.lock", '[[package]]\nname="me"\nversion="0.1.0"\n[[package]]\nname="time"\nversion="0.1.42"\nsource="registry+https://github.com/rust-lang/crates.io-index"\n', ["time@0.1.42"], 0],
  ["composer.lock", '{"packages":[{"name":"a/b","version":"v1.2.0","notification-url":"https://packagist.org/downloads/","dist":{"url":"https://api.github.com/x"}},{"name":"a/own","version":"v1.2.0","dist":{"url":"https://api.github.com/y"}},{"name":"a/c","version":"dev-main","notification-url":"https://packagist.org/downloads/"}],"packages-dev":[]}', ["a/b@1.2.0"], 2],
  ["Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.1)\n      dep (>= 1)\n    nokogiri (1.15.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n", ["nokogiri@1.15.0", "rack@2.0.1"], 0],
  ["go.mod", "module m\n\ngo 1.21\n\nrequire (\n\tx.org/a v1.2.3\n\tx.org/b v0.1.0 // indirect\n\tx.org/c v1.0.0\n)\n\nrequire x.org/d v1.1.1\n\nreplace x.org/c => ../c\n", ["x.org/a@1.2.3", "x.org/b@0.1.0", "x.org/d@1.1.1"], 1],
];
for (const [file, text, want, gaps] of formats)
  test(`parses ${file}: ${want[0]}`, async () => {
    const r = await collectDeps(await project({ [file]: text }));
    assert.deepEqual(names(r.deps), want);
    assert.equal(r.gaps.length, gaps, JSON.stringify(r.gaps));
  });

test("CVSS 3 scores match the FIRST examples", () => {
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10);
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
  assert.equal(cvss3("CVSS:4.0/AV:N"), undefined);
  assert.equal(severityOf({ severity: [{ score: "CVSS:4.0/AV:N" }] }), "unknown");
  assert.equal(prioritise({ malicious: false, severity: "unknown" }).priority, "review");
});
test("versions order correctly", () => {
  const order = ["1.0.0-alpha.1", "1.0.0-rc.1", "1.0.0", "1.0.0.post1", "1.0.2", "1.0.10", "2.0a1", "2.0b1", "2.0rc1", "2.0"];
  assert.deepEqual([...order].reverse().sort(compareVersions), order);
  assert.equal(compareVersions("1.0", "1.0.0"), 0);
});
test("fix version comes from the branch in use", () => {
  const r = { affected: [{ package: { ecosystem: "PyPI", name: "django" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "3.2" }, { fixed: "3.2.20" }] }, { type: "ECOSYSTEM", events: [{ introduced: "4.0" }, { fixed: "4.2.3" }] }] }] };
  assert.equal(fixedVersion(r, { ecosystem: "PyPI", name: "Django", version: "3.2.1" }), "3.2.20");
  assert.equal(fixedVersion(r, { ecosystem: "PyPI", name: "Django", version: "4.1" }), "4.2.3");
});
test("secrets are found, never printed, and nothing is sent", async () => {
  mock(world());
  const token = "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF3gH6";
  const path = await project({ "a.ts": `const x = 1;\nconst t = "${token}";\n`, "b.py": 'password = "changeme-please"\napi_key = "${API_KEY_FROM_ENV}"\n' });
  const out = await scanSecretsTool({ path });
  assert.match(out, /^FOUND: 1 possible[^]*a\.ts:2 \| GitHub token/);
  assert.ok(!out.includes(token.slice(0, 8)));
  assert.equal(sent.length, 0);
  assert.equal(findSecrets("postgres://app:s3cr3tPassw0rd@db/x", "f")[0]?.hint, "14 chars");
});
test("status colors", () => {
  const cases: [string, string][] = [
    ["CLEAN: x", "🟢"], ["OK: zod", "🟢"], ["NONE FOUND in 3 files", "🟢"], ["NONE FOUND in 3 files (some files were skipped)", "🟡"],
    ["INCOMPLETE: x", "🟡"], ["NOT CHECKED: x", "🟡"], ["CAUTION: x", "🟡"], ["VULNERABLE: x\n  - [ROUTINE] a: says [FIX NOW]", "🟠"],
    ["VULNERABLE: x\n  - [FIX SOON] a", "🔴"], ["FOUND: 1", "🔴"], ["DO NOT INSTALL: x", "🔴"], ["CHECK FAILED, x", "⚪"], ["SUPPORTED: x", "🟢"], ["END OF LIFE: x", "🟠"], ["ENDING SOON: x", "🟡"], ["MISCONFIGURED: x\n| 🔴 FIX SOON | a", "🔴"], ["MISCONFIGURED: x\n| 🟠 PLAN | says 🔴 |", "🟠"], ["CVE-1: x", "🔵"],
  ];
  for (const [text, want] of cases) assert.ok(badge(text).startsWith(`${want} repoguard | `), text);
});
test("credentials without quotes, in PHP and short ones are found, look-alikes are not", () => {
  const v = "aB3dE7gH9kLmN2pQrS5tUvW8";
  const yes: [string, string][] = [
    [".env", `DB_PASSWORD=${v}`], [".env.local", `export API_KEY=${v} # live`], ["prod.env", `SECRET_KEY=${v}\r\nA=1`], ["c.yml", `db:\n  password: ${v}\n`], ["c.yaml", `- token: ${v}`],
    ["a.properties", `db.password=${v}`], ["c.php", `define('DB_PASSWORD', '${v}');`], ["c.php", `'password' => '${v}',`], ["s.py", `SECRET_KEY = "${v}"`], ["a.js", `password = "Tr0ub4dor&"`], [".env", "DB_PASSWORD=Tr0ub4dor&"],
  ];
  for (const [file, text] of yes) assert.equal(findSecrets(text, file).length, 1, `${file} ${text}`);
  assert.equal(findSecrets(`db:\n  password: ${v}\n`, "c.yml")[0]!.line, 2);
  const no: [string, string][] = [
    ["a.py", `password = get_password_from_vault1()`], ["a.go", `token := newToken12345`], ["c.yml", "token: ${{ secrets.GITHUB_TOKEN }}"], ["c.yml", "secret: my-app-secret-v2"], ["c.yml", "password: *db_password1"],
    ["c.yml", "password: /run/secrets/db_password1"], ["c.yml", "password: ENC[AES256_GCM,data:8djK2s==]"], [".env", "DB_PASSWORD="], [".env", "DB_PASSWORD=changeme123"], [".env", "API_KEY=$OTHER_KEY_1"], [".env.example", "API_KEY=your_api_key_123"],
    ["a.js", `password: "Password"`], ["a.js", `password: "password1"`], ["a.js", `token: "refresh-2"`], ["a.js", `get("password", "${v}")`], ["c.yml", "secretName: aB3dE7gH9kLmN2pQ"],
  ];
  for (const [file, text] of no) assert.deepEqual(findSecrets(text, file), [], `${file} ${text}`);
  const r = (n: number) => v.repeat(3).slice(0, n);
  for (const t of [`SG.${r(22)}.${r(43)}`, `hf_${r(34)}`, `whsec_${r(32)}`, `GOCSPX-${r(28)}`, `https://hooks.slack.com/services/T0ABCDEFG/B0ABCDEFG/${r(24)}`]) assert.equal(findSecrets(t, "a.js").length, 1, t.slice(0, 6));
  assert.equal(findSecrets(`SG.${r(22)}.${r(43)}`, "a.js")[0]!.hint, "SG.…, 69 chars");
});

test("examples and names are not reported as secrets, real values are", () => {
  const none = ["SOURCE_PASSWORD='&lt;a-password&gt;'", "https://user:password@server.example.com:9200", "https://bob:Xk29dkWq@db.example.org/x", 'token = "SOME_SECRET_NAME"', "postgres://app:password@db/x"];
  for (const t of none) assert.deepEqual(findSecrets(t, "f"), [], t);
  for (const t of ["https://bob:Xk29dkWq@db.acme.com/x", 'token = "SOME_9f3K_NAMEx1"', "https://bob:Xk29dkWq@notexample.com/"]) assert.equal(findSecrets(t, "f").length, 1, t);
});
test("invented package names and IDs are called out", async () => {
  mock(() => 404);
  assert.match(await checkPackage({ ecosystem: "npm", name: "nope" }), /^DO NOT INSTALL/);
  assert.match(await explainVulnerability({ id: "CVE-2099-99999" }), /^NOT FOUND/);
  mock(() => 503);
  await assert.rejects(explainVulnerability({ id: "CVE-2099-99999" }), /Could not look up/);
});
