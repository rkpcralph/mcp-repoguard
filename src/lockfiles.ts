import { AsyncLocalStorage } from "node:async_hooks";
import type { Dirent } from "node:fs";
import { readFile, readdir, stat } from "node:fs/promises";
import { between, hasControl, linkTarget, limited, plain, readProjectFile, without, rel } from "./safe.ts";
import { basename, dirname, join, resolve, sep } from "node:path";
import { mapLimit } from "./http.ts";
import { type Pom, readPom } from "./pom.ts";
import { parse as parseToml } from "smol-toml";
import { parse as yaml } from "yaml";
import { type VcpkgFile, isOwn, readVcpkg } from "./clibs.ts";
import { type GradleFile, gradleProject } from "./gradle.ts";

export type Manager = "npm" | "pnpm" | "yarn" | "bun" | "pip" | "venv" | "uv" | "poetry" | "cargo" | "composer" | "bundler" | "go" | "nuget" | "maven" | "gradle" | "pipenv" | "pdm" | "pub" | "mix" | "swift" | "pylock" | "renv" | "packages.config" | "cocoapods" | "conan" | "vcpkg";
/** Where a package comes from. `via` runs from the direct dependency down to the parent; undefined fields mean "not recorded in this file". */
export interface Origin { file: string; manager: Manager; direct?: boolean; via?: string[]; /** Packages in the same file that depend on this one. */ usedBy?: User[]; /** Path of the interpreter inside a virtual environment. */ python?: string; /** Not installed here: the version a new install would get. */ expected?: boolean; /** The parent or BOM that sets this version. */ from?: string }
export interface Unresolved { file: string; name: string; spec: string; gap: Gap }
export interface User { name: string; version: string; hidden?: boolean }
/** A version limit that the project itself sets. */
export interface Declared { file: string; ecosystem: string; name: string; spec: string }
export interface Dep { ecosystem: string; name: string; version: string; dev?: boolean; /** PHP namespaces the package provides. */ namespaces?: string[]; /** Versions of other packages that this PHP package refuses to be installed with. */ refuses?: Record<string, string>; origins: Origin[] }
export interface Gap { file: string; reason: string }
/** A file that lists only what the project asks for. What those packages pull in has to be looked up. */
export interface Loose { file: string; ecosystem: string; manager: Manager; gap?: Gap; /** Versions the project sets for packages it does not ask for itself. */ managed?: Map<string, string>; /** Per package, what it may not pull in. */ excluded?: Map<string, string[]>; /** Maven: packages without a version of their own. */ open?: (Open & { gap: Gap })[]; /** Maven: the same, for packages wherever they come from. */ never?: Map<string, string[]>; /** Maven: which parent or BOM sets a version. */ from?: Map<string, string>; /** .NET: what the project is built for. */ frameworks?: string[]; /** What a build.gradle says. */ gradle?: GradleFile; /** What a vcpkg.json says. */ vcpkg?: VcpkgFile }
export interface Open { name: string; version?: string; dev: boolean; reason: string }
/** The PHP version a project runs on: fixed in its settings, or only the lowest one it says it accepts. */
export interface Php { version: string; fixed: boolean }
type Found = Omit<Dep, "origins"> & { direct?: boolean; via?: string[]; usedBy?: User[] };
interface Parsed { declared?: [string, string][]; /** Ecosystem of `declared`, when it is not Python. */ declaredIn?: string; ruby?: string; python?: string; php?: Php; interpreter?: string; manager: Manager; deps: Found[]; gaps: string[]; /** Other requirement files this one reads. */ includes?: string[]; /** .NET packages whose version is kept elsewhere. */ unversioned?: string[]; /** Requirements without an exact version. */ unpinned?: string[]; /** The file lists only what the project asks for, perhaps not what that pulls in. */ partial?: boolean; open?: Open[]; pom?: Pom; frameworks?: string[]; /** Maven: see Loose. */ managed?: Map<string, string>; excluded?: Map<string, string[]>; vcpkg?: VcpkgFile }
type Sibling = (name: string) => string | undefined;

const PUBLIC_HOSTS = new Set([
  "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "index.crates.io", "rubygems.org", "packagist.org", "api.nuget.org", "pub.dev", "pub.dartlang.org",
  "cloud.r-project.org", "cran.r-project.org", "cran.rstudio.com", "packagemanager.posit.co", "packagemanager.rstudio.com", "bioconductor.org",
]);
const list = (name: string) => (process.env[name] ?? "").split(",").map((s) => s.trim()).filter(Boolean);

function isPublicHost(url: string): boolean {
  if (/^(git|ssh)\b|^[\w.-]+@/.test(url)) return false; // a git address can just as well be a private repository
  try {
    const host = new URL(url).host;
    return PUBLIC_HOSTS.has(host) || url === "https://github.com/" || list("REPOGUARD_TRUSTED_REGISTRIES").includes(host);
  } catch {
    return false;
  }
}

export function isPrivateName(name: string): boolean {
  // Python and others treat these spellings as the same name, so the setting does too.
  const same = (s: string) => s.toLowerCase().replace(/[-_.]+/g, "-");
  const own = same(name);
  if (list("REPOGUARD_PRIVATE_PACKAGES").some((p) => (p.endsWith("*") ? own.startsWith(same(p.slice(0, -1))) : own === same(p)))) return true;
  return [...list("GOPRIVATE"), ...list("GONOSUMDB")].map((p) => p.replace(/\/?\*$/, "")).some((p) => p.includes(".") && !p.includes("*") && (name === p || name.startsWith(`${p}/`)));
}

/** Collects dependencies and who needs whom, and keeps private packages out of anything sent to a public service. */
class Collector {
  deps: (Found & { id: string })[] = [];
  gaps: string[] = [];
  private nodes = new Map<string, { name: string; version: string; hidden: boolean; needs: string[] }>();
  private withheld = 0;
  private manager: Manager;
  constructor(manager: Manager) { this.manager = manager; }
  add(ecosystem: string, name: string, version: unknown, o: { dev?: boolean; source?: string; id?: string; needs?: (string | undefined)[]; direct?: boolean; namespaces?: string[]; refuses?: Record<string, string> } = {}) {
    const id = o.id ?? `${name}@${version}`;
    const hidden = isPrivateName(name) || !!(o.source && !isPublicHost(o.source));
    this.nodes.set(id, { name, version: String(version), hidden, needs: (o.needs ?? []).filter((n) => n !== undefined) });
    if (hidden) this.withheld++;
    else if (typeof version !== "string" || !version) this.gaps.push(`${plain(name, 100)}: no resolved version`);
    // Branches, web addresses and the like: no advisory can match those, and an address can hold login details.
    else if (!(ecosystem === "Maven" ? /^[\w.+-]{1,100}$/ : /^\d[\w.+!~-]{0,150}$/).test(version) || !/^[^\s<>"'`|\\]{1,250}$/.test(name) || hasControl(name)) this.gaps.push(`${plain(name, 100)}: has no normal version number, not checked`);
    else this.deps.push({ id, ecosystem, name, version, ...(o.dev ? { dev: true } : {}), ...(o.direct === undefined ? {} : { direct: o.direct }), ...(o.namespaces?.length ? { namespaces: o.namespaces } : {}), ...(o.refuses && Object.keys(o.refuses).length ? { refuses: o.refuses } : {}) });
  }
  /** Shortest path from the project's own dependencies to every package. */
  done(roots: Iterable<string | undefined> = []): Parsed {
    const parent = new Map<string, string | undefined>();
    const queue: string[] = [];
    for (const r of roots) if (r !== undefined && this.nodes.has(r) && !parent.has(r)) { parent.set(r, undefined); queue.push(r); }
    for (let i = 0; i < queue.length; i++)
      for (const n of this.nodes.get(queue[i]!)!.needs) if (this.nodes.has(n) && !parent.has(n)) { parent.set(n, queue[i]); queue.push(n); }
    if (this.withheld) this.gaps.push(`${this.withheld} package(s) from a private or non-registry source, not sent to OSV`);
    const users = new Map<string, User[]>();
    for (const { name, version, hidden, needs } of this.nodes.values())
      for (const n of new Set(needs)) users.set(n, [...(users.get(n) ?? []), { name, version, ...(hidden ? { hidden } : {}) }]);
    const deps = this.deps.map(({ id, ...rest }): Found => {
      const d = users.has(id) ? { ...rest, usedBy: users.get(id)! } : rest;
      if (!parent.has(id)) return d;
      const via: string[] = [];
      for (let p = parent.get(id); p !== undefined; p = parent.get(p)) via.unshift(this.nodes.get(p)!.name);
      return via.length ? { ...d, direct: false, via } : { ...d, direct: true };
    });
    return { manager: this.manager, deps, gaps: this.gaps.map((g) => plain(g)) };
  }
}

const parseYaml = (text: string): any => yaml(text, { prettyErrors: false });
const keys = (...objects: any[]): string[] => objects.flatMap((o) => Object.keys(o ?? {}));
const JS_FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
const jsDeps = (o: any): [string, string][] => JS_FIELDS.flatMap((f) => Object.entries<any>(o?.[f] ?? {}).map(([k, v]): [string, string] => [k, String(v?.version ?? v)]));

function npmLock(text: string): Parsed {
  const c = new Collector("npm");
  const lock = JSON.parse(text);
  if (lock.packages) {
    const at = new Set(Object.keys(lock.packages));
    // Same lookup as Node: try node_modules here, then in every parent folder.
    const resolve = (from: string, dep: string): string | undefined => {
      for (let dir = from; ; dir = dir.includes("/") ? dir.slice(0, dir.lastIndexOf("/")) : "") {
        const path = `${dir && `${dir}/`}node_modules/${dep}`;
        if (at.has(path)) return path;
        if (!dir) return undefined;
      }
    };
    const roots: (string | undefined)[] = [];
    for (const [path, p] of Object.entries<any>(lock.packages)) {
      const needs = jsDeps(p).map(([d]) => resolve(path, d));
      if (!path.includes("node_modules/")) { roots.push(...needs); continue; }
      if (p.link) continue;
      const name = p.name ?? path.slice(path.lastIndexOf("node_modules/") + 13);
      c.add("npm", name, p.version, { id: path, needs, dev: p.dev, source: p.resolved });
    }
    return c.done(roots);
  }
  const walkV1 = (deps: Record<string, any> = {}) => {
    for (const [name, d] of Object.entries(deps)) {
      const alias = /^npm:(.+)@([^@]+)$/.exec(d.version ?? "");
      c.add("npm", alias?.[1] ?? name, alias?.[2] ?? d.version, { dev: d.dev, source: d.resolved ?? (/^(\d|npm:)/.test(d.version ?? "") ? undefined : String(d.version)) });
      walkV1(d.dependencies);
    }
  };
  walkV1(lock.dependencies);
  return c.done();
}

function pnpmLock(text: string): Parsed {
  const c = new Collector("pnpm");
  const lock = parseYaml(text) ?? {};
  const bare = (k: string) => k.replace(/^\//, "").replace(/\(.*$/, "");
  const ref = (name: string, v: string) => (/^(@[^/]+\/)?[^@/]+@/.test(bare(v)) ? bare(v) : `${name}@${bare(v)}`);
  const needs = new Map<string, string[]>();
  for (const [k, p] of Object.entries<any>({ ...lock.packages, ...lock.snapshots }))
    needs.set(bare(k), [...(needs.get(bare(k)) ?? []), ...jsDeps({ dependencies: p?.dependencies, optionalDependencies: p?.optionalDependencies }).map(([n, v]) => ref(n, v))]);
  for (const [key, p] of Object.entries<any>(lock.packages ?? {})) {
    const k = bare(key);
    const m = /^((?:@[^/]+\/)?[^@/]+)[@/]([^/]+)$/.exec(k);
    if (!m || !/^\d/.test(m[2]!)) c.gaps.push(`${k}: not a registry package`);
    else c.add("npm", m[1]!, m[2]!.replace(/_.*$/, ""), { id: `${m[1]}@${m[2]}`, needs: needs.get(k), dev: p?.dev, source: p?.resolution?.tarball });
  }
  return c.done(Object.values<any>(lock.importers ?? { ".": lock }).flatMap((i) => jsDeps(i).map(([n, v]) => ref(n, v))));
}

function yarnLock(text: string, sibling: Sibling): Parsed {
  const c = new Collector("yarn");
  const byRange = new Map<string, string>();
  if (/^__metadata:/m.test(text)) {
    const entries = Object.entries<any>(parseYaml(text)).filter(([k]) => k !== "__metadata");
    for (const [key, p] of entries) for (const k of key.split(/,\s*/)) byRange.set(k, p.resolution);
    const needs = (p: any) => jsDeps(p).map(([n, v]) => byRange.get(`${n}@${v}`) ?? byRange.get(`${n}@npm:${v}`));
    const roots: (string | undefined)[] = [];
    for (const [key, p] of entries) {
      const m = /^((?:@[^/]+\/)?[^@]+)@(\w+):/.exec(p.resolution ?? "");
      if (m?.[2] === "workspace") roots.push(...needs(p));
      else if (m?.[2] === "npm") c.add("npm", m[1]!, String(p.version), { id: p.resolution, needs: needs(p) });
      else c.gaps.push(`${key}: not a registry package`);
    }
    return c.done(roots);
  }
  const found = [];
  for (const block of text.split(/\n(?=\S)/)) {
    const head = /^"?((?:@[^/\s"]+\/)?[^@\s"]+)@(?:npm:((?:@[^/\s"]+\/)?[^@\s"]+)@)?/.exec(block);
    const version = /^ {2}version "([^"]+)"/m.exec(block)?.[1];
    if (!head || !version || block.startsWith("#")) continue;
    const name = head[2] ?? head[1]!;
    const id = `${name}@${version}`;
    for (const k of block.slice(0, block.indexOf(":\n")).split(/,\s*/)) byRange.set(k.replace(/^"|"$/g, ""), id);
    const wants = [...block.matchAll(/^ {4}"?((?:@[^/\s"]+\/)?[^@\s"]+)"? "?([^"\n]+)"?$/gm)].map((m) => `${m[1]}@${m[2]}`);
    found.push({ name, version, id, wants, source: /^ {2}resolved "([^"]+)"/m.exec(block)?.[1] });
  }
  for (const f of found) c.add("npm", f.name, f.version, { id: f.id, source: f.source, needs: f.wants.map((w) => byRange.get(w)) });
  const manifest = sibling("package.json");
  return c.done(manifest ? jsDeps(JSON.parse(manifest)).map(([n, v]) => byRange.get(`${n}@${v}`)) : []);
}

function bunLock(text: string): Parsed {
  const c = new Collector("bun");
  // bun.lock is JSON with trailing commas; YAML flow syntax accepts exactly that.
  const lock = parseYaml(text);
  const packages: Record<string, any[]> = lock.packages ?? {};
  const split = (k: string) => k.match(/(?:@[^/]+\/)?[^/]+/g) ?? [];
  const resolve = (from: string[], dep: string): string | undefined => {
    for (let n = from.length; n >= 0; n--) {
      const k = [...from.slice(0, n), dep].join("/");
      if (Object.hasOwn(packages, k)) return k;
    }
    return undefined;
  };
  const roots = Object.values<any>(lock.workspaces ?? {}).flatMap((w) => jsDeps(w).map(([d]) => resolve(w.name ? [w.name] : [], d)));
  for (const [key, p] of Object.entries(packages)) {
    const m = /^((?:@[^/]+\/)?[^@]+)@(.+)$/.exec(String(p[0]));
    if (m?.[2]!.startsWith("workspace:")) continue;
    if (!m || !/^\d/.test(m[2]!)) { c.gaps.push(`${key}: not a registry package`); continue; }
    const meta = p.find((x) => x && typeof x === "object");
    c.add("npm", m[1]!, m[2]!, { id: key, needs: jsDeps(meta).map(([d]) => resolve(split(key), d)), source: /^https?:/.test(p[1]) ? p[1] : undefined });
  }
  return c.done(roots);
}

function requirements(text: string): Parsed {
  const includes: string[] = [];
  const c = new Collector("pip");
  const unpinned: string[] = [];
  const declared: [string, string][] = [];
  const privateIndex = [...text.matchAll(/^[ \t]*(?:--index-url|--extra-index-url|--find-links|-f|-i)[ \t=]+(\S+)/gm)].find((m) => !isPublicHost(m[1]!));
  if (privateIndex) return { manager: "pip", deps: [], gaps: ["uses a private package index, nothing sent to OSV"] };
  for (const raw of text.replace(/\\\r?\n/g, " ").split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, "").trim();
    const include = /^(?:-r|--requirement)[ \t=]*(\S+)/.exec(line)?.[1];
    if (include) includes.push(include);
    if (!line || (line.startsWith("-") && !/^(-e|--editable)\b/.test(line))) continue;
    const m = /^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(.*)$/.exec(line.replace(/\s*(;|--hash).*$/, ""));
    if (m?.[2] && /^[<>=!~]/.test(m[2])) declared.push([m[1]!, m[2]]);
    const pin = /^===?\s*([^\s,*]+)$/.exec(m?.[2] ?? "");
    if (m && pin) c.add("PyPI", m[1]!, pin[1]);
    else if (m && !/^@/.test(m[2]!)) unpinned.push(m[1]!);
    else c.gaps.push(`${m?.[1] ?? "a requirement"}: not from a package registry`);
  }
  return { ...c.done(), includes, unpinned, declared, partial: !/--hash=|^[ \t]*# +via\b|autogenerated by/m.test(text) };
}

export const pyName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "-");
const pyReq = (r: unknown) => pyName(/^[\w.-]+/.exec(String(r))?.[0] ?? "");

function pythonLock(manager: "uv" | "poetry") {
  return (text: string, sibling: Sibling): Parsed => {
    const c = new Collector(manager);
    const packages = (parseToml(text).package ?? []) as any[];
    const ids = new Map<string, string>();
    for (const p of packages) ids.set(pyName(p.name), `${p.name}@${p.version}`);
    const ref = (d: any) => (d.version && typeof d.version === "string" ? `${d.name}@${d.version}` : ids.get(pyName(d.name)));
    const roots: (string | undefined)[] = [];
    for (const p of packages) {
      const s = p.source ?? {};
      const listed: any[] = Array.isArray(p.dependencies) ? p.dependencies : [];
      const needs = Array.isArray(p.dependencies) || manager === "uv" ? listed.map(ref) : keys(p.dependencies).map((d) => ids.get(pyName(d)));
      if (s.editable || s.virtual) {
        roots.push(...needs, ...[p["optional-dependencies"], p["dev-dependencies"]].flatMap((g) => Object.values<any>(g ?? {}).flat().map(ref)));
        continue;
      }
      c.add("PyPI", p.name, p.version, { source: s.git || s.type === "git" ? "git:" : s.registry ?? s.url ?? s.path ?? s.directory, dev: p.category === "dev", needs });
    }
    const manifest = manager === "poetry" ? sibling("pyproject.toml") : undefined;
    if (manifest) {
      const d: any = parseToml(manifest);
      const t = d.tool?.poetry ?? {};
      const names = [
        ...keys(t.dependencies, t["dev-dependencies"], ...Object.values<any>(t.group ?? {}).map((g) => g.dependencies)).map(pyName),
        ...[d.project?.dependencies ?? [], ...Object.values<any>(d.project?.["optional-dependencies"] ?? {})].flat().map(pyReq),
      ];
      roots.push(...names.map((n) => ids.get(n)));
    }
    // The oldest Python the project says it supports: an upgrade has to work there too.
    const python = /^(?:requires-python|python-versions)\s*=\s*"[^"]*?(?:>=?|\^|~=?|==)\s*(\d+\.\d+)/m.exec(manager === "uv" ? text : text.slice(Math.max(0, text.lastIndexOf("[metadata]"))))?.[1];
    return { ...c.done(roots), ...(python ? { python } : {}) };
  };
}

function cargoLock(text: string): Parsed {
  const c = new Collector("cargo");
  const packages = (parseToml(text).package ?? []) as any[];
  const ids = new Map(packages.map((p) => [p.name, `${p.name}@${p.version}`]));
  const ref = (d: string) => { const [name, version] = d.split(" "); return version ? `${name}@${version}` : ids.get(name); };
  const roots: (string | undefined)[] = [];
  for (const p of packages) {
    const needs = (p.dependencies ?? []).map(ref);
    if (!p.source) { roots.push(...needs); continue; } // workspace member
    const official = /^(registry|sparse)\+https:\/\/(github\.com\/rust-lang\/crates\.io-index|index\.crates\.io)/.test(p.source);
    c.add("crates.io", p.name, p.version, { needs, ...(official ? {} : { source: p.source }) });
  }
  return c.done(roots);
}

function composerLock(text: string, sibling: Sibling): Parsed {
  const c = new Collector("composer");
  const lock = JSON.parse(text);
  for (const [key, dev] of [["packages", false], ["packages-dev", true]] as const)
    for (const p of lock[key] ?? [])
      // Packages from the public registry report their downloads there; the download address itself says little.
      c.add("Packagist", p.name, String(p.version ?? "").replace(/^v/, ""), { id: p.name, needs: keys(p.require), namespaces: keys(p.autoload?.["psr-4"], p.autoload?.["psr-0"]).filter(Boolean), refuses: Array.isArray(p.conflict) ? undefined : p.conflict, dev, source: p["notification-url"] ?? "git:" });
  const manifest = JSON.parse(sibling("composer.json") ?? "{}");
  const fixed = lock["platform-overrides"]?.php ?? manifest.config?.platform?.php;
  const lowest = /^\s*(?:>=|\^|~)?\s*(\d+(?:\.\d+)*)/.exec(String(manifest.require?.php ?? ""))?.[1];
  const php = typeof fixed === "string" ? { version: fixed, fixed: true } : lowest ? { version: lowest, fixed: false } : undefined;
  return { ...c.done(keys(manifest.require, manifest["require-dev"])), ...(php ? { php } : {}) };
}

function gemfileLock(text: string): Parsed {
  const c = new Collector("bundler"), declared: [string, string][] = [];
  let roots: string[] = [], ruby: string | undefined;
  for (const section of text.split(/\n(?=[A-Z])/)) {
    const kind = /^[A-Z ]+/.exec(section)?.[0].trim();
    if (kind === "DEPENDENCIES") {
      const asked = [...section.matchAll(/^ {2}([^\s!]+)(?: \(([^)\n]*)\))?/gm)];
      roots = asked.map((m) => m[1]!);
      declared.push(...asked.filter((m) => m[2]).map((m): [string, string] => [m[1]!, m[2]!]));
    }
    if (kind === "RUBY VERSION") ruby = /^ +ruby (\d+(?:\.\d+)+)/m.exec(section)?.[1];
    if (kind !== "GEM" && kind !== "GIT") continue;
    const source = /^ {2}remote: (\S+)/m.exec(section)?.[1];
    for (const spec of section.split(/\n(?= {4}\S)/).slice(1)) {
      const m = /^ {4}(\S+) \(([^)]+)\)/.exec(spec);
      if (!m) continue;
      const needs = [...spec.matchAll(/^ {6}(\S+)/gm)].map((n) => n[1]!);
      c.add("RubyGems", m[1]!, m[2]!.replace(/-(x86|x64|arm|aarch|java|universal).*$/, ""), { id: m[1]!, needs, source: kind === "GIT" ? "git:" : source });
    }
  }
  return { ...c.done(roots), declared, declaredIn: "RubyGems", ...(ruby ? { ruby } : {}) };
}

function goMod(text: string): Parsed {
  const c = new Collector("go");
  const entries: { word: string; line: string; indirect: boolean }[] = [];
  let block = "";
  for (const raw of text.split(/\r?\n/)) {
    const cut = raw.indexOf("//"), line = (cut < 0 ? raw : raw.slice(0, cut)).trim(), indirect = cut >= 0 && /^\/\/\s{0,10}indirect\b/.test(raw.slice(cut));
    if (block) { if (line === ")") block = ""; else if (line) entries.push({ word: block, line, indirect }); continue; }
    const m = /^(require|replace)\b(.*)$/.exec(line);
    if (!m) continue;
    if (m[2]!.trim() === "(") block = m[1]!; else entries.push({ word: m[1]!, line: m[2]!.trim(), indirect });
  }
  const unquote = (s?: string) => s?.replace(/^["`]|["`]$/g, "");
  const replaced = new Set(entries.filter((e) => e.word === "replace").map((e) => unquote(e.line.split(/\s+/)[0])));
  for (const { line, indirect } of entries.filter((e) => e.word === "require")) {
    const [name, version] = line.split(/\s+/).map(unquote);
    if (replaced.has(name!)) c.gaps.push(`${name}: has a replace directive`);
    else c.add("Go", name!, version?.replace(/^v/, ""), { direct: !indirect });
  }
  const go = /^go\s+(\d+)\.(\d+)/m.exec(text);
  if (go && Number(go[1]) === 1 && Number(go[2]) < 17) c.gaps.push("go < 1.17: transitive modules are not listed in go.mod");
  return c.done();
}

function nugetLock(text: string): Parsed {
  const c = new Collector("nuget");
  const roots: string[] = [];
  for (const packages of Object.values<any>(JSON.parse(text).dependencies ?? {})) {
    const ids = new Map(Object.entries<any>(packages).map(([n, p]) => [n.toLowerCase(), `${n}@${p.resolved}`]));
    const needs = (p: any) => keys(p.dependencies).map((d) => ids.get(d.toLowerCase()));
    for (const [name, p] of Object.entries<any>(packages)) {
      if (p.type === "Project") { roots.push(...needs(p).filter((n) => n !== undefined)); continue; }
      if (p.type === "Direct") roots.push(`${name}@${p.resolved}`);
      c.add("NuGet", name, p.resolved, { needs: needs(p) });
    }
  }
  return c.done(roots);
}

/** Older .NET projects. NuGet writes down everything it installed here, also what came along, but not which is which. */
function packagesConfig(text: string): Parsed {
  const c = new Collector("packages.config");
  if (!/<packages[\s>/]/i.test(text)) throw new Error("not a packages.config");
  for (const m of uncomment(text).matchAll(/<package\s([^>]{0,2000})>/gi)) {
    const of = (k: string) => new RegExp(String.raw`\b${k}\s*=\s*["']([^"']*)["']`, "i").exec(m[1]!)?.[1];
    const name = of("id");
    if (name) c.add("NuGet", name, of("version"), { dev: /^true$/i.test(of("developmentDependency") ?? "") });
  }
  return c.done();
}

const uncomment = (xml: string) => without(xml, "<!--", "-->");

function csproj(text: string): Parsed {
  const c = new Collector("nuget");
  const unversioned: string[] = [];
  const xml = uncomment(text);
  for (const m of xml.matchAll(/<Package(Reference|Version)\s([^>]{0,1000})>/g)) {
    const end = m.index + m[0].length, close = m[2]!.endsWith("/") ? -1 : xml.slice(end, end + 5000).indexOf(`</Package${m[1]}>`);
    const body = close < 0 ? "" : xml.slice(end, end + close);
    const name = /\b(?:Include|Update)="([^"]+)"/.exec(m[2]!)?.[1];
    const version = /\bVersion(?:Override)?="([^"]+)"/.exec(m[2]!)?.[1] ?? /<Version(?:Override)?>([^<]+)</.exec(body)?.[1]?.trim();
    if (!name) continue;
    if (!version) { if (/\bInclude=/.test(m[2]!)) unversioned.push(name); continue; } // the version then comes from Directory.Packages.props
    const exact = /^\[?\s{0,10}(\d[\w.+-]*)\s{0,10}\]?$/.exec(version)?.[1];
    if (exact) c.add("NuGet", name, exact, { direct: true });
    else c.gaps.push(`${name}: version ${version} is not exact`);
  }
  const frameworks = [...xml.matchAll(/<TargetFrameworks?>([^<]{1,500})</g)].flatMap((m) => m[1]!.split(";")).map((f) => f.trim()).filter((f) => /^[\w.-]+$/.test(f));
  return { ...c.done(), unversioned, partial: true, frameworks };
}

function pom(text: string): Parsed {
  const c = new Collector("maven");
  const xml = without(uncomment(text), "<exclusions>", "</exclusions>");
  const tag = (s: string, t: string) => between(s, `<${t}>`, `</${t}>`)[0]?.trim();
  const props = new Map([...(between(xml, "<properties>", "</properties>")[0] ?? "").matchAll(/<([\w.-]{1,200})>([^<]{0,500})<\//g)].map((m) => [m[1]!, m[2]!.trim()]));
  const fill = (v?: string) => v?.replace(/\$\{([^}]{1,200})\}/g, (all, k) => props.get(k) ?? all);
  const blocks = (s: string) => between(s, "<dependency>", "</dependency>").map((d) => ({
    name: `${fill(tag(d, "groupId"))}:${fill(tag(d, "artifactId"))}`, version: fill(tag(d, "version")), scope: tag(d, "scope"),
  }));
  const managed = new Map(between(xml, "<dependencyManagement>", "</dependencyManagement>").flatMap(blocks).map((d) => [d.name, d.version]));
  const open: Open[] = [];
  for (const d of blocks(without(xml, "<dependencyManagement>", "</dependencyManagement>"))) {
    const version = d.version ?? managed.get(d.name);
    if (version && /^\d[\w.+-]*$/.test(version)) c.add("Maven", d.name, version, { direct: true, dev: d.scope === "test" });
    else {
      const reason = `${plain(d.name, 200)}: version comes from a parent, BOM or range`;
      c.gaps.push(reason);
      if (!version || version.includes("${")) open.push({ name: d.name, ...(version ? { version } : {}), dev: d.scope === "test", reason });
    }
  }
  const excluded = new Map(between(uncomment(text), "<dependency>", "</dependency>").flatMap((d) => {
    const names = between(d, "<exclusion>", "</exclusion>").map((e) => `${fill(tag(e, "groupId"))}:${fill(tag(e, "artifactId")) ?? "*"}`), own = without(d, "<exclusions>", "</exclusions>");
    return names.length ? [[`${fill(tag(own, "groupId"))}:${fill(tag(own, "artifactId"))}`, names] as const] : [];
  }));
  return { ...c.done(), partial: true, open, pom: readPom(text), managed: new Map([...managed].flatMap(([n, v]) => (v && /^\d[\w.+-]*$/.test(v) ? [[n, v] as const] : []))), excluded };
}

function gradleLock(text: string): Parsed {
  const c = new Collector("gradle");
  for (const m of text.matchAll(/^([^#\s:]+:[^:\s]+):([^=\s]+)=(.*)$/gm))
    c.add("Maven", m[1]!, m[2]!, { dev: m[3]!.split(",").every((x) => /^test/i.test(x)) });
  return c.done();
}

function pipfileLock(text: string): Parsed {
  const c = new Collector("pipenv");
  const lock = JSON.parse(text);
  const sources: any[] = lock._meta?.sources ?? [];
  for (const [group, packages] of Object.entries<any>(lock)) {
    if (group === "_meta") continue;
    for (const [name, p] of Object.entries<any>(packages)) {
      const source = p.git ?? p.path ?? p.file ?? (sources.find((s) => s.name === p.index) ?? sources[0])?.url;
      c.add("PyPI", name, /^==\s*(\S+)$/.exec(p.version ?? "")?.[1], { source, dev: group !== "default" });
    }
  }
  return c.done();
}

function pdmLock(text: string, sibling: Sibling): Parsed {
  const c = new Collector("pdm");
  const manifest: any = parseToml(sibling("pyproject.toml") ?? "");
  // The lock file does not say which index a package came from, so with a private index in play none are sent.
  const other = (manifest.tool?.pdm?.source ?? []).map((s: any) => String(s.url)).find((u: string) => !isPublicHost(u));
  const packages = (parseToml(text).package ?? []) as any[];
  const ids = new Map(packages.map((p) => [pyName(p.name), `${p.name}@${p.version}`]));
  for (const p of packages) c.add("PyPI", p.name, p.version, { source: p.git ?? p.url ?? p.path ?? other, needs: (p.dependencies ?? []).map((d: string) => ids.get(pyReq(d))) });
  const wanted = [manifest.project?.dependencies ?? [], ...Object.values<any>(manifest.project?.["optional-dependencies"] ?? {}), ...Object.values<any>(manifest["dependency-groups"] ?? {}), ...Object.values<any>(manifest.tool?.pdm?.["dev-dependencies"] ?? {})].flat();
  return c.done(wanted.filter((r) => typeof r === "string").map((r) => ids.get(pyReq(r))));
}

/** The lock format that Python tools share (PEP 751). */
function pylock(text: string): Parsed {
  const c = new Collector("pylock");
  const lock: any = parseToml(text), packages = (lock.packages ?? []) as any[];
  const ids = new Map(packages.map((p) => [pyName(p.name), `${p.name}@${p.version}`]));
  for (const p of packages) c.add("PyPI", p.name, p.version, {
    source: p.vcs ? "git:" : p.directory ? "folder:" : p.archive ? p.archive.url ?? "file:" : p.index ?? p.wheels?.[0]?.url ?? p.sdist?.url,
    needs: (p.dependencies ?? []).map((d: any) => (d.version ? `${d.name}@${d.version}` : ids.get(pyName(String(d.name))))),
  });
  const python = /(?:>=?|~=|==)\s*(\d+\.\d+)/.exec(String(lock["requires-python"] ?? ""))?.[1];
  return { ...c.done(), ...(python ? { python } : {}) };
}

function renvLock(text: string): Parsed {
  const c = new Collector("renv");
  const lock = JSON.parse(text), packages = lock.Packages ?? {};
  const urls = new Map<string, string>((lock.R?.Repositories ?? []).map((r: any) => [String(r.Name), String(r.URL)]));
  for (const [key, p] of Object.entries<any>(packages)) {
    const name = String(p.Package ?? key), from = String(p.Repository ?? "CRAN"), bio = p.Source === "Bioconductor";
    // A name such as CRAN can be given to a repository of your own, so its address decides.
    const source = bio ? undefined : p.Source !== "Repository" ? "git:" : urls.get(from) ?? (/^(CRAN|RSPM|P3M)$/.test(from) ? undefined : from);
    const needs = [p.Requirements, p.Depends, p.Imports, p.LinkingTo].flat().flatMap((n) => { const m = /^[A-Za-z][\w.]*/.exec(String(n ?? ""))?.[0]; return m && packages[m] ? [`${packages[m].Package ?? m}@${packages[m].Version}`] : []; });
    c.add(bio ? "Bioconductor" : "CRAN", name, p.Version, { source, needs: [...new Set(needs)] });
  }
  return c.done();
}

/** CocoaPods. Parts of one pod, such as Firebase/Core, have the version of the pod itself. */
function podLock(text: string): Parsed {
  const c = new Collector("cocoapods"), lock = parseYaml(text);
  if (!Array.isArray(lock?.PODS) && !lock?.["PODFILE CHECKSUM"]) throw new Error("not a Podfile.lock");
  const read = (s: unknown) => { const m = /^"?([^\s/(]+)(?:\/[^\s(]+)?(?:\s+\(([^)]*)\))?/.exec(String(s)); return m ? { name: m[1]!, version: m[2] } : undefined; };
  const local = new Set(keys(lock["EXTERNAL SOURCES"])), repos = Object.entries<any>(lock["SPEC REPOS"] ?? {}).filter(([url]) => !/^trunk$|^https:\/\/(github\.com\/CocoaPods\/Specs|cdn\.cocoapods\.org)/i.test(url)).flatMap(([, l]) => l ?? []).map((n) => read(n)?.name), own = new Set(repos);
  const pods = new Map<string, { version?: string; needs: Set<string> }>();
  for (const p of lock.PODS ?? []) {
    const [head, needs] = typeof p === "string" ? [p, []] : Object.entries<any>(p)[0]!, r = read(head);
    if (!r) { c.gaps.push("a package could not be read"); continue; }
    const pod = pods.get(r.name) ?? { version: r.version, needs: new Set<string>() };
    for (const n of needs ?? []) { const name = read(n)?.name; if (name && name !== r.name) pod.needs.add(name); }
    pods.set(r.name, pod);
  }
  const id = (n: string) => (pods.has(n) ? `${n}@${pods.get(n)!.version}` : undefined);
  for (const [name, { version, needs }] of pods) c.add("CocoaPods", name, version, { needs: [...needs].map(id), ...(local.has(name) || own.has(name) ? { source: "git:" } : {}) });
  if (c.deps.length) c.gaps.push("there are few public reports about CocoaPods packages, so a flaw can be missing here");
  return c.done((lock.DEPENDENCIES ?? []).map((d: unknown) => id(read(d)?.name ?? "")));
}

const FEW_REPORTS = "public reports about C and C++ libraries are often not tied to a package, so a flaw can be missing here";
/** "zlib/1.2.13#revision%time", or with "@company/channel" for a package of your own. */
const conanRef = (s: unknown) => { const m = /^([\w.+-]+)\/([^@#%\s]+)(?:@([^#%\s]*))?/.exec(String(s)); return m ? { name: m[1]!, version: m[2]!, ...(m[3] && m[3] !== "_/_" ? { source: "git:" } : {}) } : undefined; };
function conanLock(text: string): Parsed {
  const c = new Collector("conan"), lock = JSON.parse(text), nodes = Object.entries<any>(lock.graph_lock?.nodes ?? {});
  if (!Array.isArray(lock.requires) && !lock.graph_lock) throw new Error("not a conan.lock");
  for (const [list, dev] of [[lock.requires, false], [lock.build_requires, true]] as const) for (const r of list ?? []) { const d = conanRef(Array.isArray(r) ? r[0] : r); if (d) c.add("ConanCenter", d.name, d.version, { dev, source: d.source }); else c.gaps.push("a package could not be read"); }
  const ids = new Map(nodes.flatMap(([k, n]) => { const d = conanRef(n.ref); return d ? [[k, { ...d, id: `${d.name}@${d.version}`, n }] as const] : []; }));
  const needs = (n: any) => (n.requires ?? []).map((k: string) => ids.get(String(k))?.id);
  for (const d of ids.values()) c.add("ConanCenter", d.name, d.version, { source: d.source, needs: needs(d.n) });
  if (c.deps.length) c.gaps.push(FEW_REPORTS);
  return c.done(nodes.filter(([k]) => !ids.has(k)).flatMap(([, n]) => needs(n)));
}
function conanText(text: string): Parsed {
  const c = new Collector("conan");
  for (const m of text.matchAll(/^\[(requires|tool_requires|build_requires|test_requires)\]([^[]*)/gm)) for (const line of m[2]!.split(/\r?\n/)) {
    const d = conanRef(line.replace(/#.*$/, "").trim());
    if (!d) continue;
    if (/^\[/.test(d.version)) c.gaps.push(`${d.name}: version ${d.version} is not exact`); else c.add("ConanCenter", d.name, d.version, { direct: true, dev: m[1] !== "requires", source: d.source });
  }
  if (c.deps.length) c.gaps.push(FEW_REPORTS);
  c.gaps.push("no conan.lock: only direct packages checked, not what they pull in");
  return c.done();
}

/** vcpkg decides the versions through a moment in its own history, so most are only known after looking that up. */
function vcpkgJson(text: string, sibling: Sibling): Parsed {
  const c = new Collector("vcpkg"), v = readVcpkg(text, sibling("vcpkg-configuration.json"));
  const own = v.needs.filter((n) => isOwn(v, n.name)), open = v.needs.filter((n) => !own.includes(n) && !v.fixed.has(n.name));
  for (const n of v.needs) if (v.fixed.has(n.name)) c.add("vcpkg", n.name, v.fixed.get(n.name), { direct: true, ...(own.includes(n) ? { source: "git:" } : {}) });
  if (v.needs.length) c.gaps.push(FEW_REPORTS);
  if (open.length && !v.baseline) c.gaps.push(`${open.slice(0, 5).map((n) => n.name).join(", ")}${open.length > 5 ? ` and ${open.length - 5} more` : ""}: no version, because there is no "builtin-baseline"`);
  return { ...c.done(), partial: true, vcpkg: v };
}

function pubLock(text: string): Parsed {
  const c = new Collector("pub");
  for (const [name, p] of Object.entries<any>(parseYaml(text)?.packages ?? {})) {
    if (p.source === "sdk") continue; // part of Dart or Flutter itself
    c.add("Pub", name, p.version, { source: p.source === "hosted" ? p.description?.url : `${p.source}:`, dev: p.dependency === "direct dev", ...(String(p.dependency).startsWith("direct") ? { direct: true } : { direct: false }) });
  }
  return c.done();
}

function mixLock(text: string): Parsed {
  const c = new Collector("mix");
  for (const line of text.split("\n")) {
    const name = /^\s*"([\w.-]+)":\s*\{/.exec(line)?.[1];
    if (!name) continue;
    const hex = /^\s*"[^"]+":\s*\{:hex,\s*:"?([\w.-]+)"?,\s*"([^"]+)"/.exec(line);
    const repo = [...line.matchAll(/\],\s*"([\w:.-]+)"/g)].at(-1)?.[1] ?? "hexpm";
    if (hex) c.add("Hex", hex[1]!, hex[2]!, repo === "hexpm" ? {} : { source: `${repo}:` });
    else c.add("Hex", name, "git", { source: "git:" });
  }
  return c.done();
}

function swiftResolved(text: string): Parsed {
  const c = new Collector("swift");
  const lock = JSON.parse(text);
  for (const p of lock.pins ?? lock.object?.pins ?? []) {
    const url = String(p.location ?? p.repositoryURL ?? "").replace(/^git@([^:/]+):/, "https://$1/").replace(/^ssh:\/\/(?:\w+@)?/, "https://");
    const name = url.replace(/^https?:\/\//, "").replace(/\.git$/, "").replace(/\/$/, "");
    // Swift has no registry: a public web address is all there is. An ssh address points to someone's own access.
    if (p.state?.version) c.add("SwiftURL", name, p.state.version, { source: /^https:\/\/(github|gitlab)\.com\//.test(String(p.location ?? p.repositoryURL)) ? "https://github.com/" : "git:" });
    else c.gaps.push(`${p.identity ?? p.package ?? name}: follows a branch or commit, no version to check`);
  }
  return c.done();
}

/** Reads what is really installed in a virtual environment. */
async function installed(venv: string): Promise<Parsed | undefined> {
  if (!(await stat(join(venv, "pyvenv.cfg")).catch(() => undefined))) return undefined;
  const c = new Collector("venv");
  const libs = await readdir(join(venv, "lib")).catch(() => [] as string[]);
  const sites = [...libs.filter((l) => l.startsWith("python")).map((l) => join(venv, "lib", l, "site-packages")), join(venv, "Lib", "site-packages")];
  const infos = new Set<string>();
  for (const site of sites) for (const e of await readdir(site).catch(() => [] as string[])) if (e.endsWith(".dist-info")) infos.add(join(site, e));
  const found = await mapLimit([...infos], 16, async (dir) => {
    const text = await readFile(join(dir, "METADATA"), "utf8").catch(() => undefined);
    const head = text?.split(/\r?\n\r?\n/, 1)[0] ?? "";
    const field = (f: string) => new RegExp(`^${f}: *(.+?)\\s*$`, "m").exec(head)?.[1];
    const url = await readFile(join(dir, "direct_url.json"), "utf8").catch(() => undefined);
    const requested = !!(await stat(join(dir, "REQUESTED")).catch(() => undefined));
    const needs = [...head.matchAll(/^Requires-Dist: *(.+)$/gm)].map((m) => m[1]!).filter((r) => !/\bextra\s*==/.test(r)).map(pyReq);
    return { dir: basename(dir), name: field("Name"), version: field("Version"), local: !!url, requested, needs };
  });
  const roots: string[] = [];
  const seen = new Set<string>();
  for (const p of found) {
    if (!p.name) { c.gaps.push(`${p.dir}: unreadable package information`); continue; }
    const id = pyName(p.name);
    if (seen.has(id)) c.gaps.push(`${p.name}: installed more than once`);
    seen.add(id);
    if (p.requested) roots.push(id);
    c.add("PyPI", p.name, p.version, { id, needs: p.needs, ...(p.local ? { source: "local:" } : {}) });
  }
  const python = /^version(?:_info)?\s*=\s*(\d+\.\d+(?:\.\d+)?)/m.exec(await readFile(join(venv, "pyvenv.cfg"), "utf8"))?.[1];
  return found.length ? { ...c.done(roots), ...(python ? { python } : {}), interpreter: (await stat(join(venv, "Scripts")).catch(() => undefined)) ? "Scripts/python.exe" : "bin/python" } : undefined;
}

const PARSERS: Record<string, (text: string, sibling: Sibling) => Parsed> = {
  "package-lock.json": npmLock, "npm-shrinkwrap.json": npmLock, "pnpm-lock.yaml": pnpmLock, "yarn.lock": yarnLock, "bun.lock": bunLock,
  "uv.lock": pythonLock("uv"), "poetry.lock": pythonLock("poetry"), "Cargo.lock": cargoLock, "composer.lock": composerLock,
  "Gemfile.lock": gemfileLock, "go.mod": goMod, "packages.lock.json": nugetLock, "packages.config": packagesConfig, "Directory.Packages.props": csproj, "pom.xml": pom,
  "gradle.lockfile": gradleLock, "Pipfile.lock": pipfileLock, "pdm.lock": pdmLock, "pubspec.lock": pubLock, "mix.lock": mixLock, "Package.resolved": swiftResolved, "pylock.toml": pylock, "renv.lock": renvLock, "Podfile.lock": podLock, "conan.lock": conanLock, "conanfile.txt": conanText, "vcpkg.json": vcpkgJson,
};
const SIBLINGS: Record<string, string> = { "yarn.lock": "package.json", "poetry.lock": "pyproject.toml", "pdm.lock": "pyproject.toml", "composer.lock": "composer.json", "vcpkg.json": "vcpkg-configuration.json" };
const PROJECT_FILE = /\.(cs|fs|vb)proj$/;
const UNSUPPORTED = /^(bun\.lockb|deno\.lock|Cartfile\.resolved|rebar\.lock|stack\.yaml\.lock|cabal\.project\.freeze|conanfile\.py|build\.sbt|environment\.ya?ml|setup\.py|setup\.cfg|cpanfile|Manifest\.toml|paket\.lock)$/;
const LOCKED_BY: Record<string, string[]> = {
  "package.json": ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"],
  "pyproject.toml": ["uv.lock", "poetry.lock", "pdm.lock", "pylock.toml"],
  "Cargo.toml": ["Cargo.lock"], "composer.json": ["composer.lock"], "Gemfile": ["Gemfile.lock"],
  "Pipfile": ["Pipfile.lock"], "pubspec.yaml": ["pubspec.lock"], "mix.exs": ["mix.lock"], "Package.swift": ["Package.resolved"],
  "build.gradle": ["gradle.lockfile"], "build.gradle.kts": ["gradle.lockfile"],
};
/** Folders that only ever hold installed packages, caches or tool data. */
const SKIP_DIRS = new Set(["node_modules", ".git", ".venv", "venv", "site-packages", ".next", ".terraform", "__pycache__", ".tox", ".cache", "@eaDir"]);
/**
 * Folders that can hold either generated files or real source. They are searched, unless a marker inside proves that a tool filled them.
 * Skipping them by name alone once hid the dependency files of a project that keeps them in "build".
 */
const GENERATED: Record<string, string[]> = { vendor: ["autoload.php", "modules.txt", "bundle"], target: ["CACHEDIR.TAG", ".rustc_info.json", "maven-status"] };

const REQUIREMENTS = /^(requirements.*|.+[-_.]requirements)\.txt$/;
const parserFor = (name: string, folder = "") => PARSERS[name] ?? (REQUIREMENTS.test(name) || (folder === "requirements" && /^(?!constraints).*\.txt$/.test(name)) ? requirements : PROJECT_FILE.test(name) ? csproj : /^pylock\.[\w-]+\.toml$/.test(name) ? pylock : undefined);

const without_python = (deps: any) => { const { python: _, ...rest } = deps ?? {}; return rest; };

function declaresDeps(name: string, text: string): boolean {
  if (name.startsWith("build.gradle")) return /\bdependencies[ \t]*\{/.test(text);
  if (name === "mix.exs") return /\{\s*:\w+\s*,\s*(?:"|git:|github:|\w+:)/.test(text);
  if (name === "Package.swift") return /\.package\s*\(\s*(?:name:[^,]+,\s*)?url:/.test(text);
  if (name === "pubspec.yaml") { const y: any = parseYaml(text); return [y?.dependencies, y?.dev_dependencies].some((s) => Object.values<any>(s ?? {}).some((v) => !v?.sdk && !v?.path)); }
  if (name === "Gemfile") return /^[ \t]*gem[ \t]/m.test(text);
  const d: any = name.endsWith(".json") ? JSON.parse(text) : parseToml(text);
  const sets = [d.packages, d["dev-packages"], d.dependencies, d.devDependencies, d.optionalDependencies, d["dev-dependencies"], d["build-dependencies"], d.workspace?.dependencies, ...Object.values<any>(d.target ?? {}).map((t) => t?.dependencies), d.require, d["require-dev"], d.project?.dependencies,
    d.project?.["optional-dependencies"], d["dependency-groups"], without_python(d.tool?.poetry?.dependencies), d.tool?.poetry?.["dev-dependencies"],
    ...Object.values<any>(d.tool?.poetry?.group ?? {}).map((g) => g?.dependencies), d.tool?.pdm?.["dev-dependencies"], d.tool?.uv?.["dev-dependencies"]];
  return sets.some((s) => s && Object.keys(s).length > 0);
}

/** Whether a lockfile in a parent folder also holds the packages of this subfolder, which only is so for a workspace. */
async function coversFolder(lock: string, name: string, folder: string, manifest: string): Promise<boolean> {
  try {
    if (name === "bun.lockb") return true; // reported as unsupported anyway
    const text = await readProjectFile(lock, LOCK_LIMIT);
    const parseYaml = (t: string): any => limited(t.length, () => yaml(t));
    switch (name) {
      case "package-lock.json": case "npm-shrinkwrap.json": return Object.hasOwn(JSON.parse(text).packages ?? {}, folder);
      case "pnpm-lock.yaml": return Object.hasOwn(parseYaml(text)?.importers ?? {}, folder);
      case "bun.lock": return Object.hasOwn(parseYaml(text)?.workspaces ?? {}, folder);
      case "yarn.lock": return /^__metadata:/m.test(text) ? text.includes(`@workspace:${folder}"`) || text.includes(`@workspace:${folder}\n`) : !!JSON.parse(await readProjectFile(join(dirname(lock), "package.json"))).workspaces;
      case "uv.lock": return [`editable = "${folder}"`, `virtual = "${folder}"`].some((s) => text.includes(s));
      case "Cargo.lock": { const own = (parseToml(await readProjectFile(manifest)) as any).package?.name; return !own || ((parseToml(text).package ?? []) as any[]).some((p) => p.name === own && !p.source); }
      case "pubspec.lock": return /^resolution:\s*workspace/m.test(await readProjectFile(manifest));
      case "mix.lock": return /lockfile:/.test(await readProjectFile(manifest));
      default: return false;
    }
  } catch { return false; }
}
/** Large projects have large lockfiles. */
const LOCK_LIMIT = 40 * 1024 * 1024;

const listings = new AsyncLocalStorage<Map<string, Promise<Dirent[]>>>();
/** Lets everything inside `fn` share folder listings. Every check walks the project, which is slow on a network drive. */
export const withSharedListings = <T>(fn: () => Promise<T>): Promise<T> => listings.run(new Map(), fn);
function listFolder(dir: string): Promise<Dirent[]> {
  const shared = listings.getStore();
  const known = shared?.get(dir);
  if (known) return known;
  const fresh = readdir(dir, { withFileTypes: true });
  shared?.set(dir, fresh);
  return fresh;
}

export async function walk(root: string, onFile: (path: string, name: string) => void, maxFiles = 200_000, onDir?: (path: string, names: string[], generated: boolean) => void, onLink?: (path: string, name: string) => void): Promise<Gap[]> {
  const gaps: Gap[] = [];
  let seen = 0;
  const visit = async (dir: string): Promise<void> => {
    let entries;
    try {
      entries = await listFolder(dir);
    } catch (e) {
      gaps.push({ file: rel(root, dir) || ".", reason: `unreadable directory (${(e as NodeJS.ErrnoException).code})` });
      return;
    }
    const names = entries.map((e) => e.name);
    const generated = dir !== root && (names.includes("pyvenv.cfg") || !!GENERATED[basename(dir)]?.some((m) => names.includes(m)));
    onDir?.(dir, names, generated);
    if (generated) return;
    const dirs: string[] = [];
    for (const e of entries) {
      if (hasControl(e.name)) { if (e.name !== "Icon\r") gaps.push({ file: rel(root, dir) || ".", reason: `"${plain(e.name, 60)}" has control characters in its name, skipped` }); continue; }
      if (e.isSymbolicLink()) onLink?.(join(dir, e.name), e.name);
      if (e.isDirectory() && !SKIP_DIRS.has(e.name)) dirs.push(join(dir, e.name));
      else if (e.isFile() && ++seen <= maxFiles) onFile(join(dir, e.name), e.name);
    }
    if (seen <= maxFiles) await Promise.all(dirs.map(visit));
  };
  await visit(root);
  if (seen > maxFiles) gaps.push({ file: ".", reason: `stopped after ${maxFiles} files; scan a subdirectory instead` });
  return gaps;
}

export interface Collected { deps: Dep[]; gaps: Gap[]; files: string[]; declared: Declared[]; /** Python version per virtual environment. */ pythons: Map<string, string>; /** PHP version per composer.lock. */ phps: Map<string, Php>; /** Ruby version per Gemfile.lock. */ rubies: Map<string, string>; /** Requirements whose version is not known here. */ unresolved: Unresolved[]; loose: Loose[]; poms: Map<string, Pom>; /** Folders left out because a tool filled them. */ skipped: string[] }

export async function collectDeps(root: string): Promise<Collected> {
  if (!(await stat(root)).isDirectory()) throw new Error(`${root} is not a directory`);
  const found: string[] = [];
  const skipped: string[] = [];
  const links: string[] = [];
  const wanted = (path: string, name: string) => !!(parserFor(name, basename(dirname(path))) || UNSUPPORTED.test(name) || LOCKED_BY[name]);
  const gaps = await walk(root, (path, name) => { if (wanted(path, name)) found.push(path); }, undefined,
    (path, _, generated) => { if (generated) skipped.push(rel(root, path)); }, (path, name) => { if (wanted(path, name)) links.push(path); });
  for (const path of links) {
    // Workspaces link to a file elsewhere in the project, which is then found by itself.
    const t = await linkTarget(root, path);
    if (t.state !== "inside" || !t.path || !found.includes(t.path)) gaps.push({ file: rel(root, path), reason: t.state === "outside" ? "is a link to a place outside the project, not followed" : "is a link, not followed" });
  }
  found.sort();
  const all = new Set(found);
  const deps = new Map<string, Dep>();
  const files: string[] = [];
  const declared: Declared[] = [];
  const pythons = new Map<string, string>();
  const phps = new Map<string, Php>();
  const rubies = new Map<string, string>();
  const unresolved: Unresolved[] = [];
  const loose: Loose[] = [];
  const poms = new Map<string, Pom>();
  const builds: Parameters<typeof gradleProject>[2] = new Map();
  const unknown = (file: string, name: string, parsed: Parsed, reason: string) => {
    const gap = { file, reason };
    gaps.push(gap);
    if (!isPrivateName(name)) unresolved.push({ file, name, spec: parsed.declared?.find(([n]) => n === name)?.[1] ?? "", gap });
  };

  const merge = (file: string, parsed: Parsed) => {
    files.push(file);
    if (parsed.python) pythons.set(file, parsed.python);
    if (parsed.php) phps.set(file, parsed.php);
    if (parsed.ruby) rubies.set(file, parsed.ruby);
    for (const [name, spec] of parsed.declared ?? []) declared.push({ file, ecosystem: parsed.declaredIn ?? "PyPI", name, spec });
    gaps.push(...parsed.gaps.map((reason) => ({ file, reason })));
    for (const { direct, via, usedBy, ...d } of parsed.deps) {
      const origin: Origin = { file, manager: parsed.manager, ...(direct === undefined ? {} : { direct }), ...(via ? { via } : {}), ...(usedBy ? { usedBy } : {}), ...(parsed.interpreter ? { python: parsed.interpreter } : {}) };
      const key = `${d.ecosystem}|${d.name}|${d.version}`;
      const have = deps.get(key);
      if (!have) deps.set(key, { ...d, origins: [origin] });
      else {
        const same = have.origins.find((o) => o.file === file);
        if (!same) have.origins.push(origin);
        else {
          if (direct && !same.direct) { same.direct = true; delete same.via; }
          if (usedBy) same.usedBy = [...(same.usedBy ?? []), ...usedBy.filter((u) => !same.usedBy?.some((x) => x.name === u.name && x.version === u.version))];
        }
        if (!d.dev) delete have.dev;
      }
    }
  };
  const privateIndex = new Set<string>();
  const above = (from: string, test: (dir: string) => boolean) => { for (let dir = from; ; dir = dirname(dir)) { if (test(dir)) return true; if (dir === root || !dir.startsWith(root + sep)) return false; } };
  const environments = new Map<string, Parsed | undefined>();
  /** The nearest virtual environment at or above a Python project file, read once. */
  const environment = async (path: string): Promise<{ file: string; parsed: Parsed } | undefined> => {
    for (let dir = dirname(path); ; dir = dirname(dir)) {
      for (const name of [".venv", "venv", "env"]) {
        const venv = join(dir, name);
        if (!environments.has(venv)) {
          const parsed = privateIndex.size ? undefined : await installed(venv);
          environments.set(venv, parsed);
          if (parsed) merge(rel(root, venv), parsed);
        }
        const parsed = environments.get(venv);
        if (parsed) return { file: rel(root, venv), parsed };
      }
      if (dir === root || !dir.startsWith(root + sep)) return undefined;
    }
  };
  // With a private index in play there is no telling which installed packages are private, so none are sent.
  for (const path of found) if (parserFor(basename(path), basename(dirname(path))) === requirements && (await readProjectFile(path).then((text) => limited(text.length, () => requirements(text)), () => undefined).catch(() => undefined))?.gaps[0]?.startsWith("uses a private")) privateIndex.add(path);

  for (const path of found) {
    const name = basename(path);
    const file = rel(root, path);
    try {
      const parser = parserFor(name, basename(dirname(path)));
      if (parser) {
        if ((name === "conanfile.txt" && all.has(join(dirname(path), "conan.lock"))) || PROJECT_FILE.test(name) && all.has(join(dirname(path), "packages.lock.json"))) continue;
        const companion = SIBLINGS[name] && (await readProjectFile(join(dirname(path), SIBLINGS[name])).catch(() => undefined));
        const text = await readProjectFile(path, LOCK_LIMIT);
        const parsed = limited(text.length, () => parser(text, () => companion));
        merge(file, parsed);
        for (const i of parsed.includes ?? []) if (!all.has(resolve(dirname(path), i))) gaps.push({ file, reason: `also reads ${plain(i, 100)}, which was not checked` });
        if (parsed.unversioned?.length && !above(dirname(path), (d) => all.has(join(d, "Directory.Packages.props")))) gaps.push({ file, reason: `${parsed.unversioned.slice(0, 5).join(", ")}: no version found` });
        if (parsed.manager === "maven" && parsed.partial) {
          if (parsed.pom) poms.set(file, parsed.pom);
          const gap = parsed.deps.length ? { file, reason: "Maven has no lockfile: only direct packages checked, not what they pull in" } : undefined;
          if (gap) gaps.push(gap);
          const open = (parsed.open ?? []).flatMap((o) => { const g = gaps.find((g) => g.file === file && g.reason === plain(o.reason)); return g ? [{ ...o, gap: g }] : []; });
          loose.push({ file, ecosystem: "Maven", manager: "maven", ...(gap ? { gap } : {}), managed: parsed.managed, excluded: parsed.excluded, open });
        } else if (parsed.manager === "nuget" && parsed.partial) {
          if (parsed.deps.length) {
            const gap = { file, reason: "no packages.lock.json: only direct packages checked, not what they pull in" };
            gaps.push(gap);
            loose.push({ file, ecosystem: "NuGet", manager: "nuget", gap, frameworks: parsed.frameworks });
          }
        } else if (parsed.vcpkg) {
          if (!parsed.vcpkg.needs.length) continue;
          const gap = { file, reason: "the versions and what the packages pull in were not looked up" };
          if (parsed.vcpkg.baseline) { gaps.push(gap); loose.push({ file, ecosystem: "vcpkg", manager: "vcpkg", gap, vcpkg: parsed.vcpkg }); }
        } else if (parsed.partial) {
          const env = await environment(path);
          const have = new Set(env?.parsed.deps.map((d) => pyName(d.name)));
          const open = parsed.unpinned ?? [];
          const known = open.filter((n) => have.has(pyName(n)));
          for (const n of open) if (!have.has(pyName(n))) unknown(file, n, parsed, `${n}: not pinned to an exact version${env ? ` and not installed in ${env.file}` : ""}`);
          if (known.length) gaps.push({ file, reason: `${known.length} package(s) not pinned: checked as installed in ${env!.file}, but another install, such as a Docker build, can get other versions` });
          if (!env && (parsed.deps.length || open.length)) {
            const gap = parsed.deps.length ? { file, reason: "only the packages listed here were checked; what they pull in is unknown without a lockfile or .venv" } : undefined;
            if (gap) gaps.push(gap);
            loose.push({ file, ecosystem: "PyPI", manager: "pip", ...(gap ? { gap } : {}) });
          }
        } else for (const n of parsed.unpinned ?? []) unknown(file, n, parsed, `${n}: not pinned to an exact version`);
      } else if (UNSUPPORTED.test(name)) {
        if (name === "conanfile.py" && all.has(join(dirname(path), "conan.lock"))) continue;
        // These names are also used without listing any packages.
        const needs = name === "setup.py" || name === "setup.cfg" ? /install_requires/ : /^environment\./.test(name) ? /^dependencies:/m : name === "build.sbt" ? /libraryDependencies/ : name === "Manifest.toml" ? /julia_version|\[\[deps/ : undefined;
        if (needs && !needs.test(await readProjectFile(path))) continue;
        gaps.push({ file, reason: "format not supported, dependencies not checked" });
      } else if (await readProjectFile(path).then((text) => limited(text.length, () => declaresDeps(name, text)))) {
        if (name === "pyproject.toml") {
          const p: any = parseToml(await readProjectFile(path)).project ?? {};
          for (const r of [p.dependencies ?? [], ...Object.values<any>(p["optional-dependencies"] ?? {})].flat()) {
            const m = /^([\w.-]+)\s*(?:\[[^\]]*\])?\s*([<>=!~][^;]*)/.exec(String(r));
            if (m) declared.push({ file, ecosystem: "PyPI", name: m[1]!, spec: m[2]!.trim() });
          }
        }
        if (name === "Cargo.toml") {
          const t: any = parseToml(await readProjectFile(path)), kinds = ["dependencies", "dev-dependencies", "build-dependencies"];
          for (const set of [t, t.workspace, ...Object.values<any>(t.target ?? {})].flatMap((x) => kinds.map((k) => x?.[k])))
            for (const [n, v] of Object.entries<any>(set ?? {})) { const spec = typeof v === "string" ? v : v?.version; if (typeof spec === "string") declared.push({ file, ecosystem: "crates.io", name: String(v?.package ?? n), spec }); }
        }
        let locked = false;
        for (let dir = dirname(path); !locked; dir = dirname(dir)) {
          for (const l of LOCKED_BY[name]!) if (!locked && all.has(join(dir, l))) locked = dir === dirname(path) || (await coversFolder(join(dir, l), l, rel(dir, dirname(path)), path));
          if (dir === root || !dir.startsWith(root + sep)) break;
        }
        const env = !locked && name === "pyproject.toml" ? await environment(path) : undefined;
        if (env) gaps.push({ file, reason: `no lockfile: checked as installed in ${env.file}, but another install can get other versions` });
        else if (!locked && name.startsWith("build.gradle")) {
          const g = await gradleProject(root, path, builds), c = new Collector("gradle");
          const open = g.deps.filter((d) => !d.version), loosely = g.deps.filter((d) => d.version && !/^\d[\w.+-]*$/.test(d.version));
          for (const d of g.deps) if (!open.includes(d) && !loosely.includes(d)) c.add("Maven", d.name, d.version, { direct: true, dev: d.dev });
          merge(file, c.done());
          if (loosely.length) gaps.push({ file, reason: `${loosely.slice(0, 5).map((d) => d.name).join(", ")}${loosely.length > 5 ? ` and ${loosely.length - 5} more` : ""}: version is not exact or could not be read` });
          if (g.unread.length) gaps.push({ file, reason: plain(`could not be read: ${g.unread.slice(0, 3).join("; ")}${g.unread.length > 3 ? `; and ${g.unread.length - 3} more` : ""}`) });
          if (!g.deps.length && !g.boms.length && !g.unread.length) continue;
          const gap = { file, reason: open.length ? `no gradle.lockfile: version comes from a BOM for ${open.slice(0, 5).map((d) => plain(d.name, 100)).join(", ")}${open.length > 5 ? ` and ${open.length - 5} more` : ""}` : "no gradle.lockfile: only direct packages checked, not what they pull in" };
          gaps.push(gap);
          if (g.deps.length) loose.push({ file, ecosystem: "Maven", manager: "gradle", gap, gradle: g });
        } else if (!locked) gaps.push({ file, reason: "no lockfile in the scanned folder, installed versions unknown" });
      }
    } catch (e) {
      gaps.push({ file, reason: `could not be read (${(e as NodeJS.ErrnoException).code ?? (/^is /.test((e as Error).message) ? (e as Error).message : "not valid")})` }); // the parser's own message can quote the file
    }
  }
  return { deps: [...deps.values()], gaps, files, declared, pythons, phps, rubies, unresolved, loose, poms, skipped: skipped.sort() };
}
