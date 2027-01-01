import { readdir } from "node:fs/promises";
import { dirname, join, posix, sep } from "node:path";
import { parse as parseToml } from "smol-toml";
import { closing, withoutComments } from "./entrances.ts";
import { isInside, limited, readProjectFile } from "./safe.ts";

/** A package as a build file asks for it. Without a version, a BOM has to give one. */
export interface GradleDep { name: string; version?: string; dev: boolean; /** Resolved apart from the program itself, such as a plugin of the build or an annotation processor. */ tool?: string; excluded?: string[]; strict?: boolean }
export interface GradleBom { name: string; version: string; /** Its versions win, also over a higher one. Otherwise the highest wins. */ forced: boolean }
export interface GradleFile {
  deps: GradleDep[]; boms: GradleBom[]; /** Versions that always win. */ forced: Map<string, string>; /** Versions that are only a minimum. */ limits: Map<string, string>;
  /** Left out everywhere. */ excluded: string[]; /** Values that can replace those of a BOM. */ props: Map<string, string>; /** What could not be read. */ unread: string[];
}

const EXACT = /^\d[\w.+-]{0,99}$/;
const COORDS = /^([\w-]+(?:\.[\w-]+)*):([\w-]+(?:\.[\w-]+)*)(?::([^:@]{1,100}))?(?::[\w.-]+)?(?:@\w+)?$/;
const BOOT = "org.springframework.boot", KOTLIN = "org.jetbrains.kotlin";

/** Everything that the build files of one project share: values, version catalogs and plugin versions. */
interface Shared { values: Map<string, string>; libraries: Map<string, { name: string; version?: string }>; bundles: Map<string, string[]>; plugins: Map<string, string>; handed: string }

const dotted = (alias: string) => alias.replace(/[-_]/g, ".");
/** An entry of a list such as [versions: [spring: '6.1']], as "versions.spring". */
function listed(code: string, from: number, prefix: string, out: Map<string, string>, depth = 0): void {
  const end = closing(code, from, 60_000), body = code.slice(from + 1, end - 1), key = /(?:^|[,\n])\s*(?:\(\s*)?["']?([\w.-]{1,100})["']?(?:\s*\))?\s*:\s*(?=(["'[]))/g;
  for (let m; (m = key.exec(body));) {
    const at = m.index + m[0].length, name = prefix ? `${prefix}.${m[1]}` : m[1]!;
    if (m[2] === "[") { if (depth < 3) listed(body, at, name, out, depth + 1); key.lastIndex = closing(body, at, 60_000); }
    else { const text = /^(["'])((?:(?!\1)[^\n]){0,300})\1/.exec(body.slice(at, at + 320)); if (text) { out.set(name, text[2]!); key.lastIndex = at + text[0].length; } }
  }
}
/** Values with a name: def x = '1', val x = "1", ext.x = '1', extra["x"] = "1", and lists of them. */
export function valuesIn(code: string, out = new Map<string, string>()): Map<string, string> {
  const bare = (n: string) => n.replace(/^(?:(?:rootProject|project|gradle)\.)?(?:ext|extra)\./, "");
  const objects = [...code.matchAll(/\bobject\s+(\w+)[^{\n]{0,100}\{/g)].map((m) => ({ name: m[1]!, start: m.index, end: closing(code, m.index + m[0].length - 1, 200_000) }));
  for (const m of code.matchAll(/(?<![\w.$"'])([A-Za-z_][\w.]{0,100})\s*(?::\s*String\s*)?=\s*(["'])((?:(?!\2)[^\n]){0,300})\2/g)) { const o = objects.findLast((o) => o.start < m.index && m.index < o.end); out.set(o ? `${o.name}.${m[1]}` : bare(m[1]!), m[3]!); }
  for (const m of code.matchAll(/\b(?:ext|extra)\s*\[\s*["']([\w.-]{1,100})["']\s*\]\s*=\s*(["'])((?:(?!\2)[^\n]){0,300})\2|\bset\s*\(\s*["']([\w.-]{1,100})["']\s*,\s*(["'])((?:(?!\5)[^\n]){0,300})\5\s*\)/g)) out.set(m[1] ?? m[4]!, m[3] ?? m[6]!);
  for (const m of code.matchAll(/\bva[lr]\s+(\w+)(?:\s*:\s*String)?\s+by\s+extra\s*\(\s*"([^"\n]{0,300})"/g)) out.set(m[1]!, m[2]!);
  for (const m of code.matchAll(/(?<![\w.$])((?:[A-Za-z_]\w*\.){0,4}[A-Za-z_]\w*)\s*=\s*(?=\[)/g)) { const name = bare(m[1]!); listed(code, m.index + m[0].length, name === "ext" ? "" : name, out); }
  return out;
}

function catalog(name: string, text: string, to: Shared): void {
  const t: any = parseToml(text);
  const version = (v: any): string | undefined => { const x = typeof v === "string" ? v : v?.ref ? t.versions?.[v.ref] : v; return typeof x === "string" ? x : x?.strictly ?? x?.require ?? x?.prefer; };
  for (const [k, v] of Object.entries<any>(t.versions ?? {})) { const x = version(v); if (x) to.values.set(`${name}.versions.${dotted(k)}`, x); }
  for (const [k, l] of Object.entries<any>(t.libraries ?? {})) {
    const [g, a, v] = typeof l === "string" ? l.split(":") : [...String(l?.module ?? `${l?.group}:${l?.name}`).split(":"), version(l?.version)];
    if (g && a) to.libraries.set(`${name}.${dotted(k)}`, { name: `${g}:${a}`, ...(v ? { version: v } : {}) });
  }
  for (const [k, list] of Object.entries<any>(t.bundles ?? {})) if (Array.isArray(list)) to.bundles.set(`${name}.bundles.${dotted(k)}`, list.map((x) => `${name}.${dotted(String(x))}`));
  for (const [k, p] of Object.entries<any>(t.plugins ?? {})) { const [id, v] = typeof p === "string" ? p.split(":") : [p?.id, version(p?.version)]; if (id) { to.values.set(`${name}.plugins.${dotted(k)}`, String(id)); if (v) to.plugins.set(String(id), v); } }
}

/** The value of a name, or of a text with names in it. */
const reader = (values: Map<string, string>) => {
  const named = (raw: string): string | undefined => {
    const n = (/^(?:(?:rootProject|project|providers)\.)?(?:property|findProperty|gradleProperty|ext\.get|extra)\s*[([]\s*["']([\w.-]+)["']/.exec(raw)?.[1] ?? /^(?:(?:rootProject|project)\.)?(?:ext|extra)\s*\[\s*["']([\w.-]+)["']\s*\]/.exec(raw)?.[1] ?? raw.replace(/\s+as\s+String$|!!$|\.toString\(\)$|\.get\(\)$|\.asProvider\(\)/g, "").replace(/^(?:(?:rootProject|project)\.)?(?:(?:ext|extra)\.)?/, "")).trim();
    return values.get(n) ?? values.get(n.split(".").slice(-2).join("."));
  };
  const fill = (text: string, depth = 0): string => (depth > 6 ? text : text.replace(/\$\{([^}]{1,200})\}|\$([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)/g, (all, a, b) => { const v = named(a ?? b) ?? (b?.includes(".") ? named(b.split(".")[0]) : undefined); return v === undefined ? all : fill(v, depth + 1); }));
  return { fill, named: (raw: string) => { const v = named(raw); return v === undefined ? undefined : fill(v); } };
};

const blocksOf = (code: string, name: string) => [...code.matchAll(new RegExp(String.raw`(?<![\w"'])(?:\w+\.)?${name}\s*(?:\([^()\n]{0,100}\)\s*)?\{`, "g"))].map((m) => ({ start: m.index, open: m.index + m[0].length - 1, end: closing(code, m.index + m[0].length - 1, 400_000) }));
const within = (list: { start: number; end: number }[], at: number) => list.some((b) => b.start < at && at < b.end);
/** exclude group: 'x', module: 'y' as "x:y". */
const excludes = (code: string) => [...code.matchAll(/\bexclude\s*\(?\s*((?:(?:group|module)\s*[:=]\s*["'][\w.*-]+["']\s*,?\s*){1,2})/g)].map((m) => `${/group\s*[:=]\s*["']([^"']+)/.exec(m[1]!)?.[1] ?? "*"}:${/module\s*[:=]\s*["']([^"']+)/.exec(m[1]!)?.[1] ?? "*"}`);
const NOT_A_LIST = /^(if|else|for|while|def|val|var|return|constraints|modules|components|exclude|because|version|transitive|isTransitive|println|apply|dependencies|when|try|catch|capabilities|attributes|artifact|registerTransform|strictly|require|prefer|reject|each|forEach|force|changing|isChanging|imports|mavenBom|dependency|dependencySet|entry|it|implementationClass)$/;
const OWN = /^(project|projects|subproject|files|fileTree|gradleApi|localGroovy|gradleTestKit|gradleKotlinDsl|npm|devNpm|peerNpm|rootProject|sourceSets|configurations|layout|tasks|zipTree)\b(?!\.ext)/;

/** Reads one build.gradle or build.gradle.kts, with what the rest of the project says about it. */
export function readGradle(text: string, shared: Shared): GradleFile {
  const own = withoutComments(text, "java"), code = `${own}\n${shared.handed}`, values = valuesIn(code, new Map(shared.values)), { fill, named } = reader(values);
  const out: GradleFile = { deps: [], boms: [], forced: new Map(), limits: new Map(), excluded: [], props: values, unread: [] };
  const build = blocksOf(code, "buildscript"), managing = blocksOf(code, "dependencyManagement"), limiting = blocksOf(code, "constraints"), plugins = new Map(shared.plugins), applied = new Set<string>();
  const miss = (what: string) => { const t = what.replace(/\s+/g, " ").trim().slice(0, 60); if (!out.unread.includes(t)) out.unread.push(t); };

  // Plugins and their versions
  for (const m of code.matchAll(/\b(?:id\s*\(?\s*["']([\w.-]+)["']|(kotlin)\s*\(\s*"([\w.-]+)"|alias\s*\(\s*([\w.]+))[ \t]*\)?[ \t]*(?:version[ \t]*\(?[ \t]*(?:["']([^"'\n]+)["']|([\w.()]+)))?([^\n]{0,60})/g)) {
    const id = m[1] ?? (m[2] ? `${KOTLIN}.${m[3]}` : named(m[4]!)), version = m[5] ? fill(m[5]) : m[6] ? named(m[6]) : undefined;
    if (!id || (m[2] && !version && !within(blocksOf(code, "plugins"), m.index))) continue;
    if (version) plugins.set(id, version);
    if (!/\bapply\s*\(?\s*false/.test(m[7]!)) applied.add(id);
  }
  for (const m of code.matchAll(/\bapply\s*\(?\s*plugin\s*[:=]\s*["']([\w.-]+)["']/g)) applied.add(m[1]!);

  // val composeBom = platform(libs.compose.bom)
  const kept = new Map([...code.matchAll(/\b(?:val|def)\s+(\w+)\s*=\s*((?:\w+\.)?(?:platform|enforcedPlatform)\s*\([^\n]{1,300}\))[ \t]*$/gm)].map((m) => [m[1]!, m[2]!]));
  for (const m of code.matchAll(/\b((?:platform|enforcedPlatform)\s*\([^\n]{1,300}\))\.let\s*\{\s*(\w+)\s*->/g)) kept.set(m[2]!, m[1]!);
  const spec = (raw: string): { name: string; version?: string; strict?: boolean }[] | "own" | undefined => {
    const e = raw.trim();
    if (!e || OWN.test(e)) return "own";
    const kotlin = /^kotlin\s*\(\s*["']([\w.-]+)["'](?:\s*,\s*["']([^"']+)["'])?/.exec(e);
    if (kotlin) return [{ name: `${KOTLIN}:kotlin-${kotlin[1]}`, ...(kotlin[2] ? { version: fill(kotlin[2]) } : {}) }];
    if (/SpringBootPlugin\.BOM_COORDINATES$/.test(e)) { const v = plugins.get(BOOT); return v ? [{ name: `${BOOT}:spring-boot-dependencies`, version: v }] : undefined; }
    if (/\bgroup\s*[:=]/.test(e)) {
      const of = (k: string) => { const m = new RegExp(String.raw`\b${k}\s*[:=]\s*(?:(["'])((?:(?!\1)[^\n]){0,200})\1|([\w.]+(?:\([^)]{0,60}\))?))`).exec(e); return m ? (m[1] ? fill(m[2]!) : named(m[3]!)) : undefined; };
      const g = of("group"), a = of("name"), v = of("version");
      return g && a ? [{ name: `${g}:${a}`, ...(v ? { version: v } : {}) }] : undefined;
    }
    const all: { name: string; version?: string; strict?: boolean }[] = [], one = (s: string) => {
      const m = COORDS.exec(fill(s).replace(/!!/, ":!!").replace(/:!!([^:]*)$/, ":$1")), strict = s.includes("!!");
      if (!m) return false;
      all.push({ name: `${m[1]}:${m[2]}`, ...(m[3] ? { version: m[3] } : {}), ...(strict ? { strict } : {}) }); return true;
    };
    // "g:a:" + version, and lists with commas
    for (const part of e.split(/,(?=\s*(?:["']|[A-Za-z_][\w.]*\s*(?:,|$)))/)) {
      const p = part.trim(), plus = /^(["'])([^"'\n]*)\1\s*\+\s*(.+)$/.exec(p), q = /^(["'])((?:(?!\1)[^\n]){0,300})\1(?:\s*,\s*[\w.]+)?$/.exec(p);
      if (!p) continue;
      if (plus) { const v = named(plus[3]!.trim()); if (!v || !one(plus[2]! + v)) return undefined; continue; }
      if (q) { if (!one(q[2]!)) return undefined; continue; }
      const n = p.replace(/\.get\(\)$|\.asProvider\(\)/g, ""), lib = shared.libraries.get(n), bundle = shared.bundles.get(n);
      if (lib) all.push({ ...lib }); else if (bundle) all.push(...bundle.flatMap((b) => shared.libraries.get(b) ?? [])); else { const v = named(n); if (!v || !one(v)) return undefined; }
    }
    return all;
  };
  const put = (given: string, config: string, inBuild: boolean, after: string, constraint: boolean) => {
    const raw = kept.get(given.trim()) ?? given;
    const wrap = /^(?:(?:project\.)?dependencies\.)?(platform|enforcedPlatform|testFixtures|create|variantOf)\s*\(/.exec(raw.trim());
    const list = spec(wrap ? raw.trim().slice(wrap[0].length, closing(raw.trim(), wrap[0].length - 1) - 1) : raw);
    if (list === "own") return;
    if (!list) { miss(raw); return; }
    const rule = /\bversion\s*\{([^}]*)\}/.exec(after)?.[1], pinned = rule && /\b(strictly|require|prefer)\s*\(?\s*(["'])([^"'\n]+)\2/.exec(rule);
    for (const d of list) {
      const version = d.version ?? (pinned ? fill(pinned[3]!) : undefined), strict = d.strict || pinned?.[1] === "strictly";
      if (wrap && /latform/.test(wrap[1]!)) { if (version && EXACT.test(version)) out.boms.push({ name: d.name, version, forced: wrap[1] === "enforcedPlatform" }); else miss(`BOM ${d.name}`); continue; }
      if (constraint) { if (version && EXACT.test(version)) (strict ? out.forced : out.limits).set(d.name, version); continue; }
      const out_ = excludes(after), tool = inBuild ? "build" : /^(kapt|ksp|annotationProcessor|\w+AnnotationProcessor|kapt\w+|ksp\w+|detektPlugins|checkstyle|pmd|jacocoAgent|spotbugs\w*|errorprone|ktlint|openapi\w*)$/.test(config) ? config : undefined;
      if (strict && version) out.forced.set(d.name, version);
      out.deps.push({ name: d.name, ...(version ? { version } : {}), dev: /test/i.test(config), ...(tool ? { tool } : {}), ...(out_.length || /\b(isTransitive|transitive)\s*=?\s*false/.test(after) ? { excluded: /\b(isTransitive|transitive)\s*=?\s*false/.test(after) ? ["*:*"] : out_ } : {}), ...(strict ? { strict } : {}) });
    }
  };
  for (const block of blocksOf(code, "dependencies")) {
    if (within(managing, block.start)) continue;
    const inBuild = within(build, block.start), body = code.slice(0, block.end - 1), start = /(?<=(?:^|[;{\n])[ \t]*)(?:"(\w+)"|(\w+))(?:\s*<[^>\n]{0,60}>)?(?:[ \t]*(\(|(?=["'\[]))|[ \t]+(?=[A-Za-z]))/g;
    start.lastIndex = block.open + 1;
    for (let m; (m = start.exec(body));) {
      const config = m[1] ?? m[2]!;
      if (NOT_A_LIST.test(config)) { if (/^(def|val|var|println|exclude|because)$/.test(config)) { const nl = body.indexOf("\n", m.index); if (nl < 0) break; start.lastIndex = nl; } continue; }
      let at = m.index + m[0].length, args: string, name = config;
      if (m[3] === "(") { const end = closing(body, at - 1, 20_000); args = body.slice(at, end - 1); at = end; }
      else { const from = at; for (let depth = 0; at < body.length; at++) { const c = body[at]!; if (c === '"' || c === "'") { const e = body.indexOf(c, at + 1); if (e < 0) break; at = e; } else if (c === "(" || c === "[") depth++; else if (c === ")" || c === "]") depth--; else if (!depth && (c === "{" || c === "}" || c === ";" || (c === "\n" && !/,\s*$/.test(body.slice(from, at))))) break; } args = body.slice(from, at); }
      if (config === "add" && /^\s*["']\w+["']\s*,/.test(args)) { name = /["'](\w+)["']/.exec(args)![1]!; args = args.slice(args.indexOf(",") + 1); }
      const closure = /^[ \t]*\{/.exec(body.slice(at, at + 40)), end = closure ? closing(body, at + closure[0].length - 1, 20_000) : at;
      // A call inside a closure of something else, such as a loop or a condition, is read like any other.
      if (/^\s*$/.test(args) || /^\s*[=.]/.test(args)) continue;
      put(args, name, inBuild, body.slice(at, end), within(limiting, m.index));
      start.lastIndex = end;
    }
  }

  // Spring's plugin for versions: what it sets wins over everything a package asks for.
  for (const block of managing) {
    const body = code.slice(block.open, block.end);
    for (const m of body.matchAll(/\bmavenBom\s*\(?\s*((["'])(?:(?!\2)[^\n]){1,300}\2|[^\n){]{1,300})/g)) { const l = spec(m[1]!); if (Array.isArray(l) && l[0]?.version && EXACT.test(l[0].version)) out.boms.push({ name: l[0].name, version: l[0].version, forced: true }); else miss(`BOM ${m[1]}`); }
    for (const m of body.matchAll(/\bdependency\s*\(?\s*((["'])(?:(?!\2)[^\n]){1,300}\2|[^\n){]{1,300})/g)) { const l = spec(m[1]!); if (Array.isArray(l) && l[0]?.version) out.forced.set(l[0].name, l[0].version); }
    for (const m of body.matchAll(/\bdependencySet\s*\(([^)]{1,300})\)\s*\{([^}]{0,5000})\}/g)) { const g = /group\s*[:=]\s*["']([^"']+)/.exec(m[1]!)?.[1], v = /version\s*[:=]\s*["']([^"']+)/.exec(m[1]!)?.[1]; if (g && v) for (const e of m[2]!.matchAll(/\bentry\s*\(?\s*["']([^"']+)/g)) out.forced.set(`${g}:${e[1]}`, fill(v)); }
  }
  const classpath = (name: string) => out.deps.find((d) => d.tool === "build" && d.name === name)?.version;
  const boot = plugins.get(BOOT) ?? classpath(`${BOOT}:spring-boot-gradle-plugin`);
  if (applied.has("io.spring.dependency-management") && applied.has(BOOT)) { if (boot && EXACT.test(boot)) out.boms.unshift({ name: `${BOOT}:spring-boot-dependencies`, version: boot, forced: true }); else miss("version of the Spring Boot plugin"); }
  const kotlin = [...applied].find((id) => id.startsWith(`${KOTLIN}.`) && /\.(jvm|android|multiplatform)$/.test(id)) ?? (applied.has("kotlin") || applied.has("kotlin-android") ? "kotlin" : undefined), lang = kotlin && ([...plugins].find(([id]) => id.startsWith(`${KOTLIN}.`))?.[1] ?? classpath(`${KOTLIN}:kotlin-gradle-plugin`));
  if (lang && EXACT.test(lang)) {
    for (const d of out.deps) if (d.name.startsWith(`${KOTLIN}:`) && !d.version) d.version = lang;
    if (!out.deps.some((d) => d.name === `${KOTLIN}:kotlin-stdlib` && !d.dev && !d.tool)) out.deps.push({ name: `${KOTLIN}:kotlin-stdlib`, version: lang, dev: false });
  }
  for (const block of blocksOf(code, "configurations(?:\\.\\w+|\\.\\w+\\s*\\([^()\\n]*\\))?")) { const body = code.slice(block.open, block.end); out.excluded.push(...excludes(body)); if (/\b(useVersion|useTarget|dependencySubstitution|substitute)\b/.test(body)) miss("rules in resolutionStrategy that replace versions"); }
  for (const m of code.matchAll(/\bforce\s*\(?\s*((?:["'][^"'\n]{3,200}["']\s*,?\s*){1,50})/g)) for (const q of m[1]!.matchAll(/["']([^"']+)["']/g)) { const c = COORDS.exec(fill(q[1]!)); if (c?.[3]) out.forced.set(`${c[1]}:${c[2]}`, c[3]); }
  for (const m of code.matchAll(/\bresolutionStrategy\.(?:eachDependency|dependencySubstitution)\b/g)) if (m) miss("rules in resolutionStrategy that replace versions");
  return out;
}

const text = (path: string) => readProjectFile(path).catch(() => "");
/** Reads a build file together with the files next to it that hold its versions. `known` keeps what several build files share. */
export async function gradleProject(root: string, path: string, known: Map<string, Promise<Shared & { top: string }>>): Promise<GradleFile> {
  const up: string[] = []; for (let dir = dirname(path); ; dir = dirname(dir)) { up.push(dir); if (dir === root || !dir.startsWith(root + sep)) break; }
  let top = up[0]!;
  for (const dir of up) if ((await text(join(dir, "settings.gradle"))) || (await text(join(dir, "settings.gradle.kts")))) { top = dir; break; }
  const key = `${top}|${dirname(path)}`;
  if (!known.has(key)) known.set(key, (async () => {
    const shared: Shared & { top: string } = { top, values: new Map(), libraries: new Map(), bundles: new Map(), plugins: new Map(), handed: "" };
    const read = async (file: string) => { const t = await text(file); return limited(t.length, () => withoutComments(t, "java")); };
    for (const name of (await readdir(join(top, "gradle")).catch(() => [] as string[])).filter((n) => /^[\w-]+\.versions\.toml$/.test(n)).slice(0, 10)) catalog(name.split(".")[0]!, await text(join(top, "gradle", name)), shared);
    // versionCatalogs { create("testLibs") { from(files("../gradle/test-libs.versions.toml")) } }
    const settled = (await read(join(top, "settings.gradle"))) + (await read(join(top, "settings.gradle.kts")));
    for (const m of settled.matchAll(/(?:\bcreate\s*\(\s*["'](\w+)["']\s*\)|\b(\w+))\s*\{\s*from\s*\(?\s*files\s*\(\s*["']([\w./-]{1,200}\.toml)["']/g)) { const file = join(top, m[3]!); if (isInside(root, file)) catalog(m[1] ?? m[2]!, await text(file), shared); }
    for (const base of ["kotlin", "java", "groovy"]) for (const name of (await readdir(join(top, "buildSrc", "src", "main", base)).catch(() => [] as string[])).filter((n) => /\.(kt|java|groovy)$/.test(n)).slice(0, 50)) { const t = await read(join(top, "buildSrc", "src", "main", base, name)); limited(t.length, () => valuesIn(t, shared.values)); }
    for (const dir of up.slice(0, up.indexOf(top) + 1).toReversed()) {
      for (const line of (await text(join(dir, "gradle.properties"))).split(/\r?\n/)) { const m = /^\s*([\w.-]+)\s*[=:]\s*(.*?)\s*$/.exec(line); if (m) shared.values.set(m[1]!, m[2]!); }
      const settings = (await read(join(dir, "settings.gradle"))) + (await read(join(dir, "settings.gradle.kts")));
      const main = dir === dirname(path) ? "" : (await read(join(dir, "build.gradle"))) + (await read(join(dir, "build.gradle.kts")));
      let more = "";
      for (const m of `${main}\n${dir === dirname(path) ? await read(path) : ""}`.matchAll(/\bapply\s*\(?\s*from\s*[:=]\s*["'](?:\$\{?(?:rootDir|rootProject\.projectDir|projectDir)\}?\/)?([\w./-]{1,200}\.gradle(?:\.kts)?)["']|\bapply\s*\(?\s*from\s*[:=]\s*(?:rootProject\.)?file\(\s*["']([\w./-]{1,200})["']/g)) { const file = posix.normalize(m[1] ?? m[2]!); if (!file.startsWith("..")) more += `\n${(await read(join(dir, file))) || (await read(join(top, file)))}`; }
      limited(settings.length + main.length + more.length, () => {
        valuesIn(settings, shared.values); valuesIn(main, shared.values); valuesIn(more, shared.values);
        const { fill, named } = reader(shared.values);
        for (const m of `${settings}\n${main}\n${more}`.matchAll(/\b(?:id\s*\(?\s*["']([\w.-]+)["']|kotlin\s*\(\s*"([\w.-]+)")[ \t]*\)?[ \t]*version[ \t]*\(?[ \t]*(?:["']([^"'\n]+)["']|([\w.]+))/g)) { const v = m[3] ? fill(m[3]) : named(m[4]!); if (v) shared.plugins.set(m[1] ?? `${KOTLIN}.${m[2]}`, v); }
        for (const [id, name] of [[BOOT, `${BOOT}:spring-boot-gradle-plugin`], [`${KOTLIN}.jvm`, `${KOTLIN}:kotlin-gradle-plugin`]] as const) { const m = new RegExp(String.raw`["']${name.replaceAll(".", "\\.")}:([^"'\n]+)["']`).exec(main); if (m) shared.plugins.set(id, fill(m[1]!)); }
        // What the file above hands to all projects below it.
        if (main) for (const name of ["allprojects", "subprojects"]) for (const b of blocksOf(main, name)) shared.handed += `\n${main.slice(b.open + 1, b.end - 1)}`;
        shared.handed += more;
      });
    }
    return shared;
  })());
  const shared = await known.get(key)!, own = await readProjectFile(path);
  return limited(own.length + shared.handed.length, () => readGradle(own, shared));
}
