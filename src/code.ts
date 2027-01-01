import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { lstat, writeFile } from "node:fs/promises";
import { availableParallelism } from "node:os";
import { join } from "node:path";
import { mapLimit } from "./http.ts";
import type { Priority } from "./intel.ts";
import type { Gap } from "./lockfiles.ts";
import { holdsPages, INLINE, inlineScripts } from "./inline.ts";
import { NO_PASSERS, type Passers, escapers, includesUnknown, passerRules, phpCallRules, phpCarrierRules, readsPhpInput, shortPassers } from "./php.ts";
import { ownRules, REPLACED } from "./rules.ts";
import { limited, readProjectFile, rel } from "./safe.ts";
import { findProgram, howTo, start, withFolder } from "./programs.ts";
import { report as progress } from "./progress.ts";
import { type Carrier, canCarry, carriersFrom, importsOf, isArgument, isPhp, isTyped, mayCarry, phpImports, phpNames, rightObject, rightTyped, typedImports, typedNames } from "./carry.ts";
import { type Change, changedFiles, nestedRepos, projectFiles } from "./secrets.ts";
import { digest, programStamp, recall, remember } from "./remember.ts";
import { withLocalCopy } from "./stage.ts";
import { VERSION } from "./version.ts";
import { readsTyped, typedCallRules, typedCarrierRules } from "./typed.ts";
import { callRules, carrierRules, readsVisitor, webRules } from "./web.ts";

const CODE = /\.(php|phtml|inc|js|mjs|cjs|jsx|ts|mts|cts|tsx|vue|py|go|java|kt|kts|scala|cs|rb|rs|swift|c|cc|cpp|cxx|h|hh|hpp|hxx|html?)$/i;
const TEMPLATE = /\.(html?|phtml|vue)$/i;
const WORKFLOW = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/;
const MAX_FILE = 1024 * 1024;
const HAS_INPUT = /\$_(GET|POST|REQUEST|COOKIE|SERVER)\b|\bfilter_input|php:\/\/input|\brequest\b|\$req\b|->input\b|get_query_var/i;
/** Names that so many classes use that one of them handing input back says nothing about the others. */
const TOO_COMMON = /^(get|find|first|value|load|fetch|read|call|invoke|make|create|handle|run|execute|process|__\w+)$/i;
const RULESETS = ["p/default", "p/php", "p/security-audit", "p/owasp-top-ten"];

export type Sure = "likely" | "possible" | "hint";
export interface CodeIssue { /** Names this one place by its code, so it survives moved lines but not changed code. */ id: string; rule: string; kind: string; file: string; line: number; message: string; priority: Priority; /** How sure Semgrep is: a likely mistake, a possible one, or only a weak hint. */ sure: Sure }
export interface CodeScan { issues: CodeIssue[]; files: number; generated: number; thirdParty: number; tests: number; /** Files of which a small part, such as template tags, was not understood. */ partly: number; /** Files that did not change since a scan less than a day ago, so its result was used. */ reused: number; /** There is C or C++ among the files. */ native?: boolean; gaps: Gap[] }

export const SURE: Sure[] = ["likely", "possible", "hint"];
const LEVEL = ["LOW", "MEDIUM", "HIGH"];
/**
 * On real projects Semgrep's medium-confidence findings were nearly all false alarms: it does not recognize a project's own
 * escaping and checking functions. So those only ask for a look, and urgency is kept for high-confidence findings.
 */
export function rate(meta: any, severity: string): { priority: Priority; sure: Sure } {
  const at = (k: string) => LEVEL.indexOf(String(meta?.[k] ?? "LOW").toUpperCase());
  const vuln = [meta?.subcategory ?? []].flat().includes("vuln");
  if (vuln && at("confidence") === 2) return { priority: at("impact") >= 1 && at("likelihood") >= 1 && at("impact") + at("likelihood") >= 3 ? "soon" : "planned", sure: "likely" };
  if (at("confidence") <= 0 && (vuln || severity !== "ERROR")) return { priority: "routine", sure: "hint" };
  return { priority: at("impact") <= 0 || severity === "INFO" ? "routine" : "review", sure: "possible" };
}

const clean = (p: string) => (process.platform === "win32" ? p.replaceAll("\\", "/") : p).replace(/^\.\//, "");
/** Rules about one JavaScript module. In a file that does not load that module they cannot match, so running out of time on them misses nothing. */
const NEEDS_MODULE: Record<string, string> = { "path-join-resolve-traversal": "path", "node-postgres-sqli": "pg", "node-mssql-sqli": "mssql", "node-knex-sqli": "knex" };
export function cannotMatch(rule: string, text: string): boolean {
  const name = NEEDS_MODULE[rule.split(".").at(-1)!];
  return !!name && !new RegExp(String.raw`(?:\brequire\s{0,9}\(\s{0,9}|\bfrom\s{0,9}|\bimport\s{0,9}\(?\s{0,9})["'\x60](?:node:)?${name}["'\x60]`).test(text);
}
interface Unfinished { file: string; /** Where it stopped, when it was one place and one rule. */ line?: number; rule?: string }
/** Where Semgrep stopped early, either on a rule or while following data through the code. */
const outOfTime = (report: any): Unfinished[] => [
  ...(report.errors ?? []).filter((e: any) => e.path && /timeout/i.test(String([e.type].flat()[0]))).map((e: any) => ({ file: clean(String(e.path)) })),
  ...(report.time?.fixpoint_timeouts ?? []).flatMap((e: any): Unfinished[] => {
    if (!e.location?.path) return [];
    // Only a message about exactly one rule says which part was missed.
    const rule = /\[rules: 1, first: ([\w.-]+)\]/.exec(String(e.message ?? ""))?.[1];
    return [{ file: clean(String(e.location.path)), ...(e.location.start?.line ? { line: e.location.start.line } : {}), ...(rule ? { rule } : {}) }];
  }),
];

/** True for matches that are known to be harmless, judged by the matched lines and the whole file. */
export function harmless(rule: string, lines: string, text: string): boolean {
  if (/missing-integrity$/.test(rule)) {
    // Meant for scripts and styles from elsewhere, but it also fires on links that load nothing, such as rel="canonical".
    const tag = /<(script|link)\b[^>]*/i.exec(lines);
    return !!tag && tag[1]!.toLowerCase() === "link" && !/\brel\s*=\s*["']?[^"'>]*(stylesheet|preload)/i.test(tag[0]);
  }
  // The own rules follow the text itself, so these need not guess when it is made safe on the same line.
  if (/raw-html-format$/.test(rule) && /\bescape\(/.test(lines)) return true;
  if (/path-join-resolve-traversal$/.test(rule) && /\bbasename\(/.test(lines)) return true;
  if (/django-no-csrf-token$/.test(rule)) return /\{[{%]\s*csrf_token\s*[%}]\}|<input\b[^>]{0,300}\bname\s*=\s*["']?[\w-]*(csrf|xsrf|_token\b|authenticity_token)|\{\{\s*form\.(hidden_tag|csrf_token)\b|\{\s*S_FORM_TOKEN|csrf_field\(|@csrf\b|wp_nonce_field|<form\b[^>]*\bmethod\s*=\s*["']?get\b/i.test(lines);
  // An HTML <select> looks like SQL to this rule. Only text with a tag and without any real SQL statement is let go.
  if (/tainted-sql-string$/.test(rule)) return /<\/?[a-z][a-z0-9]*[\s>]/i.test(lines) && !/\b(select\b(?!\s*>)[^<>]*\bfrom|insert\s+(ignore\s+)?into|replace\s+into|update\b[^<>]*\bset|delete\s+from|(create|alter|drop|truncate)\s+(table|database|view|index|user)|union\s+(all\s+)?select|where\b[^<>]*(=|\blike\b|\bin\b))/i.test(lines);
  // Only reading XML is risky; writing it is not.
  if (/use-defused-xml$/.test(rule)) return !/\b(fromstring|fromstringlist|parse|parseString|iterparse|XML|XMLID|XMLParser|XMLPullParser|make_parser)\s*\(/.test(text);
  return false;
}

/** Looks for security mistakes in the project's own source code. Returns a string when it cannot run. */
export async function scanSource(root: string, isTest: (file: string) => boolean, change?: Change): Promise<CodeScan | string> {
  const program = process.env.REPOGUARD_SEMGREP ?? findProgram("semgrep");
  if (!program) return `Semgrep is not installed. To install it: ${howTo("install", "semgrep")}`;
  const nested = await nestedRepos(root);
  const [{ files: all, gaps }, changed] = await Promise.all([projectFiles(root, nested), change && changedFiles(root, nested, change)]);
  for (const { path } of changed?.staged ?? []) if (CODE.test(path)) gaps.push({ file: rel(root, path), reason: "the staged version differs from the file on disk; only the file on disk was checked" });
  const helpers = new Set<string>(), short = new Set<string>(), takers: string[] = [], visited: string[] = [], phpVisited: string[] = [], typedVisited: string[] = [], hashes = new Map<string, string>();
  /** Files that include a variable they do not fill, and files that keep something under a name for another file. */
  const unknown = new Map<string, string[]>(), keepers: { path: string; session: boolean; names: Set<string> }[] = [];
  let input = false;
  let generated = 0, thirdParty = 0, tests = 0;
  const picked = (await mapLimit(all, 16, async (path): Promise<string[]> => {
    const file = rel(root, path);
    if (!CODE.test(file) && !WORKFLOW.test(file)) return [];
    if (changed && !changed.files.has(path)) {
      // Unchanged files are only read for the project's own escaping helpers, which changed files may use.
      if (/\.(php|phtml|inc)$/i.test(file) && !/(^|\/)(node_modules|vendor)\//.test(file)) try { const text = await readProjectFile(path, MAX_FILE); for (const name of limited(text.length, () => escapers(text))) helpers.add(name); } catch { /* not part of this check */ }
      return [];
    }
    if (/(^|\/)(node_modules|vendor)\//.test(file)) { thirdParty++; return []; }
    if (/\.min\.\w+$/.test(file)) { generated++; return []; }
    if (isTest(file)) { tests++; return []; }
    try {
      const info = await lstat(path);
      if (!info.isFile()) return [];
      const text = info.size > MAX_FILE ? undefined : await readProjectFile(path);
      // Bundled scripts have enormous lines; their source is what should be judged.
      if (/\.[cm]?js$/.test(file) && (text === undefined || text.length / text.split("\n").length > 400)) { generated++; return []; }
      if (text === undefined) { gaps.push({ file, reason: "larger than 1 MB, skipped" }); return []; }
      if (limited(text.length, () => readsVisitor(file, text))) visited.push(path);
      if (isTyped(file) && limited(text.length, () => readsTyped(file, text))) typedVisited.push(path);
      if (/\.(php|phtml|inc)$/i.test(file)) limited(text.length, () => {
        for (const name of escapers(text)) helpers.add(name);
        for (const name of shortPassers(text)) short.add(name);
        const open = includesUnknown(text);
        if (open.length) unknown.set(file, open);
        if (HAS_INPUT.test(text)) {
          input = true; if (readsPhpInput(text)) phpVisited.push(path);
          keepers.push({ path, session: /\$_SESSION\s{0,9}\[[^\]\n]{1,100}\]\s{0,9}=(?!=)/.test(text), names: new Set([...text.matchAll(/\$([a-z_]\w{0,60})\s{0,20}=(?!=)/gi)].map((m) => m[1]!)) });
        }
        if (/\bfunction\b[^(){}]{0,100}\([^()]{0,300}\$/.test(text) && /\breturn\b/.test(text)) takers.push(path);
      });
      hashes.set(path, digest(text));
      return text.trim() ? [path] : [];
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") gaps.push({ file, reason: (e as NodeJS.ErrnoException).code ? `unreadable (${(e as NodeJS.ErrnoException).code})` : (e as Error).message });
      return [];
    }
  })).flat();
  // Which functions hand their input back only matters when there is visitor input to hand back.
  if (!input) takers.length = 0;
  const wanted = new Set([...unknown.values()].flat());
  const helping = [...new Set([...takers, ...keepers.filter((k) => k.session || [...k.names].some((n) => wanted.has(n))).map((k) => k.path)])];
  if (!picked.length) return { issues: [], files: 0, generated, thirdParty, tests, partly: 0, reused: 0, gaps };

  return withFolder("rules", async (extra) => {
    const texts = new Map<string, Promise<string>>();
    const textOf = (file: string) => { if (!texts.has(file)) texts.set(file, readProjectFile(join(root, file)).catch(() => "")); return texts.get(file)!; };
    const { SEMGREP_APP_TOKEN: _, ...env } = process.env;
    const scan = async (dir: string, jobs: number, targets: string[], configs: string[], count: number): Promise<any> => {
      // Projects with thousands of files need longer than four minutes on a busy computer.
      const seconds = Math.min(900, 240 + Math.ceil(count / 10));
      const args = ["scan", "--json", "--time", "--quiet", "--metrics=off", "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--timeout", "20", "--jobs", String(jobs),
        ...REPLACED.flatMap((r) => ["--exclude-rule", r]), ...configs.flatMap((c) => ["--config", c]), "--", ...targets];
      const opts = { cwd: dir, timeout: seconds * 1000, maxBuffer: 512 * 1024 * 1024, env: { ...env, SEMGREP_SEND_METRICS: "off", SEMGREP_ENABLE_VERSION_CHECK: "0", PYTHONUTF8: "1" } };
      // Semgrep also exits with an error code when only some files failed, so judge by what it printed.
      const out = await start(program, args, opts).catch((e: Error & { stdout?: string; killed?: boolean }) => {
        if (e.killed) throw new Error(`Semgrep did not finish within ${seconds} seconds; scan a subfolder instead`);
        if (!e.stdout) throw new Error(`Semgrep failed: ${e.message.split("\n")[0]!.slice(0, 200)}`);
        return { stdout: e.stdout };
      });
      const report = JSON.parse(out.stdout);
      // Scripts out of a page count as the page itself: they stand on the same lines.
      const page = (p: unknown) => String(p).replace(INLINE, "");
      for (const r of report?.results ?? []) r.path = page(r.path);
      for (const e of report?.errors ?? []) if (e.path) { if (String(e.path).endsWith(INLINE) && [e.type].flat()[0] === "PartialParsing") e.inline = true; e.path = page(e.path); }
      for (const t of report?.time?.fixpoint_timeouts ?? []) if (t.location?.path) t.location.path = page(t.location.path);
      if (Array.isArray(report?.paths?.scanned)) report.paths.scanned = report.paths.scanned.filter((p: string) => !p.endsWith(INLINE));
      if (!Array.isArray(report?.results) || !Array.isArray(report.paths?.scanned)) throw new Error("Semgrep gave an unexpected answer");
      const fatal = (report.errors ?? []).find((e: any) => e.level === "error" && !e.path);
      if (fatal) throw new Error(`Semgrep failed: ${String(fatal.message).slice(0, 250)}`);
      return report;
    };
    // On a busy computer Semgrep gives up on parts of a file and then finds less, without an error. Those files get a second, calmer try.
    const open = async (report: any) => {
      const list = outOfTime(report), can = await Promise.all(list.map(async (u) => !u.rule || !cannotMatch(u.rule, await textOf(u.file))));
      return list.filter((_, i) => can[i]);
    };
    const jobs = Math.max(1, Math.min(4, availableParallelism() >> 1));
    interface Report { scanned: Set<string>; results: any[]; errors: any[]; unfinished: Unfinished[] }
    const thorough = async (dir: string, configs: string[], retry: boolean, count: number): Promise<Report> => {
      const first = await scan(dir, jobs, ["."], configs, count), early = await open(first), rushed = retry ? [...new Set(early.map((u) => u.file))].slice(0, 40) : [];
      const scanned = new Set<string>(first.paths.scanned.map((p: string) => clean(p)));
      if (rushed.length) progress(`own code: second try for ${rushed.length} file(s)`);
      const again = rushed.length ? await scan(dir, 1, rushed.flatMap((f) => [`./${f}`, ...(existsSync(join(dir, f + INLINE)) ? [`./${f}${INLINE}`] : [])]), configs, rushed.length).catch(() => undefined) : undefined;
      if (!again) return { scanned, results: first.results, errors: first.errors ?? [], unfinished: early };
      const redone = new Set(rushed);
      return {
        scanned, results: [...first.results, ...again.results],
        errors: [...(first.errors ?? []).filter((e: any) => !e.path || !redone.has(clean(String(e.path)))), ...(again.errors ?? [])],
        unfinished: [...early.filter((u) => !redone.has(u.file)), ...(await open(again))],
      };
    };
    const stamp = await programStamp(program), reused = new Set<string>();
    /** One round of rules over some files. Files that did not change since a recent scan are not read again. */
    const round = async (name: string, paths: string[], rules: string, sets: string[], retry = true): Promise<Report> => {
      const file = join(extra, `${name}.yml`), book = `code:${change ? "changed" : "all"}:${name}:${root}`, key = digest(VERSION, stamp, rules, ...sets, ...REPLACED);
      await writeFile(file, rules);
      const known = await recall(book, key, new Map(paths.map((p) => [rel(root, p), hashes.get(p)!])));
      if (name === "own") for (const f of known.keys()) reused.add(f);
      const todo = paths.filter((p) => !known.has(rel(root, p)));
      const { fresh, answers } = !todo.length ? { fresh: { scanned: new Set<string>(), results: [], errors: [], unfinished: [] } as Report, answers: new Map() } : await withLocalCopy(root, todo, async (dir) => {
        // Semgrep's built-in ignore list leaves out folders such as build and vendor. An ignore file of our own replaces that list.
        await writeFile(join(dir, ".semgrepignore"), "# nothing: repoguard already chose the files\n");
        if (name === "own") await mapLimit(todo.map((p) => rel(root, p)).filter(holdsPages), 16, async (f) => {
          const text = await readProjectFile(join(dir, f), MAX_FILE).catch(() => ""), scripts = /<script/i.test(text) ? limited(text.length, () => inlineScripts(text)) : undefined;
          if (scripts) await writeFile(join(dir, f + INLINE), scripts, { flag: "wx" });
        });
        const fresh = await thorough(dir, [...sets, file], retry, todo.length);
        // Only complete answers are kept, and under the content that Semgrep really read.
        const troubled = new Set([...fresh.unfinished.map((u) => u.file), ...fresh.errors.filter((e) => e.path && [e.type].flat()[0] !== "PartialParsing").map((e) => clean(String(e.path)))]);
        const of = (list: any[]) => Map.groupBy(list.filter((x) => x.path), (x) => clean(String(x.path))), results = of(fresh.results), errors = of(fresh.errors);
        const whole = fresh.errors.every((e) => e.path) ? todo.map((p) => rel(root, p)).filter((f) => fresh.scanned.has(f) && !troubled.has(f)) : [];
        const answers = new Map(await Promise.all(whole.map(async (f) => [f, { hash: digest(await readProjectFile(join(dir, f), MAX_FILE)), results: results.get(f) ?? [], errors: errors.get(f) ?? [] }] as const)));
        return { fresh, answers };
      });
      await remember(book, key, answers);
      return {
        scanned: new Set([...fresh.scanned, ...known.keys()]), unfinished: fresh.unfinished,
        results: [...fresh.results, ...[...known.values()].flatMap((a) => a.results)], errors: [...fresh.errors, ...[...known.values()].flatMap((a) => a.errors)],
      };
    };
    const findPassers = async (): Promise<Passers> => {
      if (!helping.length) return { ...NO_PASSERS, prints: [...short], namesFile: [...short] };
      // Without this step the scan still works, but it trusts every function of the project.
      const found = await round("helping", helping, passerRules([...helpers].sort()), [], false).catch(() => undefined);
      if (!found) gaps.push({ file: "own code", reason: "could not find out which of the project's own functions hand visitor input back unchanged; mistakes behind those only show as weak hints" });
      const names = (use: string) => [...new Set<string>([...short, ...(found?.results ?? []).filter((r: any) => String(r.check_id).split(".").at(-1)!.startsWith(use)).map((r: any) => String(r.extra?.message))])].filter((n) => /^\$?\w{1,100}$/.test(n) && !TOO_COMMON.test(n)).sort().slice(0, 2000);
      const kept = (id: string) => [...new Set<string>((found?.results ?? []).filter((r: any) => String(r.check_id).split(".").at(-1) === id).map((r: any) => String(r.extra?.message).replace(/["'$]/g, "")))].filter((n) => /^\w{1,60}$/.test(n)).sort().slice(0, 500);
      return { prints: names("prints"), namesFile: names("names-file"), session: kept("session"), included: kept("global").filter((n) => wanted.has(n)) };
    };
    /** Visitor input that goes through one or two of the project's own functions, mostly in other files, to a dangerous place. */
    const followed = async (php?: Passers, typed = false): Promise<any[]> => {
      const mine = php ? isPhp : typed ? isTyped : canCarry, tag = php ? "-php" : typed ? "-typed" : "", escape = [...helpers].sort();
      const start = (php ? phpVisited : typed ? typedVisited : visited).filter((p) => mine(p)).map((p) => rel(root, p));
      if (!start.length) return [];
      const files = new Set(all.map((p) => rel(root, p)).filter((f) => mine(f) && !/(^|\/)(node_modules|vendor|\.venv|venv|site-packages)\//.test(f) && !/\.min\.\w+$|\.d\.ts$/.test(f) && !isTest(f)));
      const ends = Map.groupBy(files, (f) => f.slice(f.lastIndexOf("/") + 1)), loads = new Map<string, string[]>();
      const sources = php || typed ? new Map((await mapLimit([...files].slice(0, 20_000), 16, async (f): Promise<[string, string][]> => { const text = await textOf(f); return text.length > MAX_FILE ? [] : [[f, text]]; })).flat()) : undefined, size = sources ? [...sources.values()].reduce((n, t) => n + t.length, 0) : 0;
      const names = php && phpNames(sources!), types = typed ? limited(size, () => typedNames(sources!)) : undefined;
      const importing = (f: string, text: string) => (types ? typedImports(f, text, types) : names ? phpImports(f, text, names) : importsOf(f, text, files, ends));
      const loadsOf = async (f: string) => {
        if (!loads.has(f)) { const text = await textOf(f); hashes.set(join(root, f), digest(text)); loads.set(f, text.length > MAX_FILE || text.length / text.split("\n").length > 400 ? [] : limited(text.length, () => importing(f, text))); }
        return loads.get(f)!;
      };
      // From the files that read visitor input: what they load, and what those load.
      const reach = new Map<string, Set<string>>();
      const reachOf = async (f: string) => { if (!reach.has(f)) { const out = new Set([f]); for (let step = 0; step < 2; step++) for (const x of [...out]) for (const y of await loadsOf(x)) out.add(y); reach.set(f, out); } return reach.get(f)!; };
      const near = new Set<string>(); for (const f of start.slice(0, 2000)) for (const x of await reachOf(f)) near.add(x);
      const far = new Set(near); for (const f of near) for (const x of await loadsOf(f)) far.add(x);
      const path = (f: string) => join(root, f), where = (r: any) => clean(String(r.path));
      const which = (r: any, list: Carrier[]): Carrier[] => { const id = String(r.check_id).split(".").at(-1)!, n = Number(/-(\d+)$/.exec(id)?.[1] ?? -1); return php ? list.filter((c) => c.kind === id) : list.slice(n, n + 1); };
      const carriers = async (results: any[], kind: (r: any) => string | undefined) => {
        const out: Carrier[] = [];
        for (const [f, list] of [...Map.groupBy(results, where)].sort(([a], [b]) => (a < b ? -1 : 1))) { const text = await textOf(f); out.push(...limited(text.length, () => carriersFrom(f, text, list.flatMap((r) => { const k = kind(r); return k ? [{ kind: k, given: String(r.extra?.message), line: r.start.line, col: r.start.col }] : []; })))); }
        return out;
      };
      const may = (await mapLimit([...far], 16, async (f) => { await loadsOf(f); return mayCarry(f, await textOf(f)) ? [f] : []; })).flat();
      if (!may.length) return [];
      const direct = await carriers((await round(`carry${tag}`, may.map(path), php ? phpCarrierRules(escape) : typed ? typedCarrierRules() : carrierRules(), [], false)).results, (r) => String(r.check_id).split(".").at(-1));
      if (!direct.length) return [];
      const calls = async (f: string, list: Carrier[]) => { const text = await textOf(f), near = await reachOf(f); return list.some((c) => near.has(c.file) && text.includes(c.name)); };
      // Those that are called right where visitor input comes in go first, for when there are very many.
      const early = new Set<Carrier>(); for (const f of direct.length > 150 ? start.slice(0, 2000) : []) { const text = await textOf(f), near = await reachOf(f), called = new Set(text.match(/\w+(?=\s{0,9}\()/g)); for (const c of direct) if (called.has(c.name) && near.has(c.file)) early.add(c); }
      const first = [...early, ...direct.filter((c) => !early.has(c))].slice(0, php ? 600 : 150);
      const between = (await mapLimit([...near], 16, async (f) => ((await calls(f, first)) ? [f] : []))).flat();
      const fits = async (list: Carrier[], results: any[]) => (await Promise.all(results.map(async (r) => { const near = await reachOf(where(r)), text = await textOf(where(r)), c = which(r, list).find((c) => near.has(c.file) && (!php || isArgument(text, r.start.line, r.start.col, c)) && (types ? rightTyped(text, r.start.line, c, where(r), types) : rightObject(text, r.start.line, c, where(r)))); return c ? [{ ...r, through: c }] : []; }))).flat();
      const second = between.length ? await carriers(await fits(first, (await round(`carry-on${tag}`, between.map(path), php ? phpCallRules(first, true, escape, NO_PASSERS) : (typed ? typedCallRules : callRules)(first, true), [], false)).results), (r) => r.through.kind) : [];
      const known = new Set(first.map((c) => `${c.kind}|${c.name}|${c.at}|${c.file}`)), both = [...first, ...second.filter((c) => !known.has(`${c.kind}|${c.name}|${c.at}|${c.file}`))].slice(0, php ? 900 : 300);
      const readers = (await mapLimit(start, 16, async (f) => ((await calls(f, both)) ? [f] : []))).flat();
      if (!readers.length) return [];
      const found = await fits(both, (await round(`carried${tag}`, readers.map(path), php ? phpCallRules(both, false, escape, php.prints.length + php.namesFile.length > 200 ? NO_PASSERS : php) : (typed ? typedCallRules : callRules)(both, false), [], false)).results);
      return found.map((r) => ({ ...r, check_id: `${r.through.kind}-through-function`, ...(php ? { extra: { ...r.extra, message: `${r.extra?.message} It goes there through ${r.through.name}() in ${r.through.file}.` } } : {}) }));
    };
    const calmly = (what: string, work: Promise<any[]>) => work.catch((e) => {
      gaps.push({ file: "own code", reason: `could not follow visitor input into other ${what} files: ${String((e as Error).message).slice(0, 200)}` });
      return [] as any[];
    });
    const passing = findPassers();
    const [visitor, passers, ...others] = await Promise.all([visited.length ? round("web", visited, webRules(), []) : undefined, passing, calmly("JavaScript and Python", followed()), calmly("PHP", passing.then((p) => followed(p))), calmly("Java, C# and Go", followed(undefined, true))]);
    const beyond = others.flat();
    const main = await round("own", picked, ownRules([...helpers].sort(), passers), RULESETS);
    const report = { results: [...main.results, ...(visitor?.results ?? []), ...beyond], errors: [...main.errors, ...(visitor?.errors ?? [])], unfinished: [...main.unfinished, ...(visitor?.unfinished ?? [])] };
    for (const path of picked) {
      const file = rel(root, path);
      if (!main.scanned.has(file)) gaps.push({ file, reason: "not read by Semgrep" });
    }
    const inlinePartly = report.errors.filter((e: any) => e.inline).map((e: any) => clean(String(e.path)));
    const troubled = (partial: boolean) => new Set<string>((report.errors ?? []).filter((e: any) => e.path && !e.inline && [e.type].flat()[0] === "PartialParsing" === partial).map((e: any) => clean(String(e.path))));
    const unfinished = Map.groupBy(report.unfinished as Unfinished[], (u) => u.file);
    for (const [file, all] of unfinished) {
      const places = [...new Set(all.map((u) => (u.line && u.rule ? `line ${u.line} (${u.rule.split(".").at(-1)})` : "")))];
      gaps.push({ file, reason: `partly checked: some code was too complex for Semgrep to follow in the time allowed${places.includes("") ? "" : `, for one kind of mistake each: ${places.slice(0, 4).join(", ")}${places.length > 4 ? ` and ${places.length - 4} more` : ""}`}` });
    }
    const failed = troubled(false);
    for (const f of failed) if (!unfinished.has(f)) gaps.push({ file: f, reason: "not fully checked: Semgrep could not read all of it" });
    // Skipping a few lines is normal for templates; in a program file it can hide a mistake.
    const partial = [...troubled(true)].filter((f) => !failed.has(f));
    for (const f of partial.filter((f) => !TEMPLATE.test(f))) gaps.push({ file: f, reason: "partly checked: Semgrep did not understand some lines" });
    const partly = new Set([...partial.filter((f) => TEMPLATE.test(f)), ...inlinePartly]).size;

    // Several rules often fire on the same spot: keep the strongest one per kind of mistake.
    const best = new Map<string, CodeIssue & { code: string }>();
    for (const r of report.results) {
      const m = r.extra?.metadata ?? {};
      if (m.category && m.category !== "security") continue;
      const text = await textOf(clean(String(r.path))), lines = text.split("\n").slice((r.start?.line ?? 1) - 1, r.end?.line ?? 1);
      const code = lines.join(" ").replace(/\s+/g, " ").trim() || `line ${r.start?.line}`;
      if (lines[0] && r.start?.line === r.end?.line) lines[0] = lines[0].slice(Math.max(0, (r.start?.col ?? 1) - 1));
      if (harmless(String(r.check_id), lines.join("\n"), text)) continue;
      if (/include-from-other-file$/.test(r.check_id) && !unknown.get(clean(String(r.path)))?.length) continue;
      const issue: CodeIssue & { code: string } = {
        id: "", code, rule: String(r.check_id).split(".").at(-1)!, kind: String([m.vulnerability_class ?? "Other"].flat()[0]), file: clean(String(r.path)), line: r.start?.line ?? 0,
        message: String(r.extra?.message ?? "").replace(/\s+/g, " ").trim(), ...rate(m, String(r.extra?.severity)),
      };
      if (/mutable-action-tag$/.test(issue.rule)) Object.assign(issue, { kind: "Unpinned Workflow Action", ...(/uses:\s*["']?(actions|github)\//.test(lines.join("\n")) ? { priority: "routine", sure: "hint" } : { priority: "planned" }) });
      // On a normal website nearly every plain link is just an old address, and thousands of those would hide the real mistakes.
      if (/plaintext-http-link$/.test(issue.rule) || (/md5-loose-equality$/.test(issue.rule) && !/md5|sha1|hash|token|passw/i.test(lines.join("\n"))) || (/raw-html-format$/.test(issue.rule) && /\bescape\w*\(/i.test(lines.join("\n")))) Object.assign(issue, { priority: "routine", sure: "hint" });
      const key = `${issue.file}:${issue.line}:${issue.kind.replace(/^Code Injection$/, "Command Injection")}`;
      const have = best.get(key);
      if (!have || SURE.indexOf(issue.sure) < SURE.indexOf(have.sure) || (issue.sure === have.sure && issue.priority === "soon")) best.set(key, issue);
    }
    // The same code can occur twice in a file. A number keeps those apart, so accepting one leaves the other visible.
    const times = new Map<string, number>();
    const issues = [...best.values()].sort((x, y) => x.file.localeCompare(y.file) || x.line - y.line).map(({ code, ...i }): CodeIssue => {
      const id = `code-${i.rule}-${createHash("sha256").update(`${i.file}\0${code}`).digest("hex").slice(0, 8)}`, n = (times.get(id) ?? 0) + 1;
      times.set(id, n);
      return { ...i, id: n > 1 ? `${id}-${n}` : id };
    });
    return { issues, files: picked.length, generated, thirdParty, tests, partly, reused: reused.size, native: picked.some((p) => /\.(c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(p)), gaps };
  });
}
