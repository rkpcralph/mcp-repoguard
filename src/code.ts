import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, mkdtemp, rm, writeFile } from "node:fs/promises";
import { availableParallelism, tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import { promisify } from "node:util";
import { mapLimit } from "./http.ts";
import type { Priority } from "./intel.ts";
import type { Gap } from "./lockfiles.ts";
import { escapers, ownRules, REPLACED } from "./rules.ts";
import { limited, readProjectFile } from "./safe.ts";
import { report as progress } from "./progress.ts";
import { type Change, changedFiles, nestedRepos, projectFiles } from "./secrets.ts";
import { withLocalCopy } from "./stage.ts";
import { findProgram } from "./trivy.ts";

const run = promisify(execFile);
const CODE = /\.(php|phtml|inc|js|mjs|cjs|jsx|ts|mts|cts|tsx|vue|py|go|java|kt|kts|scala|cs|rb|rs|swift|c|cc|cpp|h|hpp|html?)$/i;
const TEMPLATE = /\.(html?|phtml|vue)$/i;
const WORKFLOW = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/;
const MAX_FILE = 1024 * 1024;
const RULESETS = ["p/default", "p/php", "p/security-audit", "p/owasp-top-ten"];

export type Sure = "likely" | "possible" | "hint";
export interface CodeIssue { /** Names this one place by its code, so it survives moved lines but not changed code. */ id: string; rule: string; kind: string; file: string; line: number; message: string; priority: Priority; /** How sure Semgrep is: a likely mistake, a possible one, or only a weak hint. */ sure: Sure }
export interface CodeScan { issues: CodeIssue[]; files: number; generated: number; thirdParty: number; tests: number; /** Files of which a small part, such as template tags, was not understood. */ partly: number; gaps: Gap[] }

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

const clean = (p: string) => p.replace(/^\.\//, "");
/** Files on which Semgrep stopped early, either on a rule or while following data through the code. */
const outOfTime = (report: any): string[] => [...new Set<string>([
  ...(report.errors ?? []).filter((e: any) => e.path && /timeout/i.test(String([e.type].flat()[0]))).map((e: any) => clean(String(e.path))),
  ...(report.time?.fixpoint_timeouts ?? []).flatMap((e: any) => (e.location?.path ? [clean(String(e.location.path))] : [])),
])];

/** True for matches that are known to be harmless, judged by the matched lines and the whole file. */
export function harmless(rule: string, lines: string, text: string): boolean {
  if (/missing-integrity$/.test(rule)) {
    // Meant for scripts and styles from elsewhere, but it also fires on links that load nothing, such as rel="canonical".
    const tag = /<(script|link)\b[^>]*/i.exec(lines);
    return !!tag && tag[1]!.toLowerCase() === "link" && !/\brel\s*=\s*["']?[^"'>]*(stylesheet|preload)/i.test(tag[0]);
  }
  if (/django-no-csrf-token$/.test(rule)) return /\{[{%]\s*csrf_token\s*[%}]\}/.test(lines);
  // An HTML <select> looks like SQL to this rule. Only text with a tag and without any real SQL statement is let go.
  if (/tainted-sql-string$/.test(rule)) return /<\/?[a-z][a-z0-9]*[\s>]/i.test(lines) && !/\b(select\b(?!\s*>)[^<>]*\bfrom|insert\s+(ignore\s+)?into|replace\s+into|update\b[^<>]*\bset|delete\s+from|(create|alter|drop|truncate)\s+(table|database|view|index|user)|union\s+(all\s+)?select|where\b[^<>]*(=|\blike\b|\bin\b))/i.test(lines);
  // Only reading XML is risky; writing it is not.
  if (/use-defused-xml$/.test(rule)) return !/\b(fromstring|fromstringlist|parse|parseString|iterparse|XML|XMLID|XMLParser|XMLPullParser|make_parser)\s*\(/.test(text);
  return false;
}

/** Looks for security mistakes in the project's own source code. Returns a string when it cannot run. */
export async function scanSource(root: string, isTest: (file: string) => boolean, change?: Change): Promise<CodeScan | string> {
  const program = process.env.REPOGUARD_SEMGREP ?? findProgram("semgrep");
  if (!program) return "Semgrep is not installed. Install it with: brew install semgrep";
  const nested = await nestedRepos(root);
  const [{ files: all, gaps }, changed] = await Promise.all([projectFiles(root, nested), change && changedFiles(root, nested, change)]);
  for (const { path } of changed?.staged ?? []) if (CODE.test(path)) gaps.push({ file: relative(root, path), reason: "the staged version differs from the file on disk; only the file on disk was checked" });
  const helpers = new Set<string>();
  let generated = 0, thirdParty = 0, tests = 0;
  const picked = (await mapLimit(all, 16, async (path): Promise<string[]> => {
    const file = relative(root, path).split(sep).join("/");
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
      if (/\.(php|phtml|inc)$/i.test(file)) for (const name of limited(text.length, () => escapers(text))) helpers.add(name);
      return text.trim() ? [path] : [];
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") gaps.push({ file, reason: (e as NodeJS.ErrnoException).code ? `unreadable (${(e as NodeJS.ErrnoException).code})` : (e as Error).message });
      return [];
    }
  })).flat();
  if (!picked.length) return { issues: [], files: 0, generated, thirdParty, tests, partly: 0, gaps };

  const extra = await mkdtemp(join(tmpdir(), "repoguard-rules-"));
  try {
    const own = join(extra, "own.yml");
    await writeFile(own, ownRules([...helpers]));
    const report = await withLocalCopy(root, picked, async (dir) => {
      // Semgrep's built-in ignore list leaves out folders such as build and vendor. An ignore file of our own replaces that list.
      await writeFile(join(dir, ".semgrepignore"), "# nothing: repoguard already chose the files\n");
      const { SEMGREP_APP_TOKEN: _, ...env } = process.env;
      const scan = async (jobs: number, targets: string[]): Promise<any> => {
        const args = ["scan", "--json", "--time", "--quiet", "--metrics=off", "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--timeout", "20", "--jobs", String(jobs),
          ...REPLACED.flatMap((r) => ["--exclude-rule", r]), ...[...RULESETS, own].flatMap((c) => ["--config", c]), "--", ...targets];
        const opts = { cwd: dir, timeout: 240_000, maxBuffer: 512 * 1024 * 1024, env: { ...env, SEMGREP_SEND_METRICS: "off", SEMGREP_ENABLE_VERSION_CHECK: "0" } };
        // Semgrep also exits with an error code when only some files failed, so judge by what it printed.
        const out = await run(program, args, opts).catch((e: Error & { stdout?: string; killed?: boolean }) => {
          if (e.killed) throw new Error("Semgrep did not finish within 240 seconds; scan a subfolder instead");
          if (!e.stdout) throw new Error(`Semgrep failed: ${e.message.split("\n")[0]!.slice(0, 200)}`);
          return { stdout: e.stdout };
        });
        const report = JSON.parse(out.stdout);
        if (!Array.isArray(report?.results) || !Array.isArray(report.paths?.scanned)) throw new Error("Semgrep gave an unexpected answer");
        const fatal = (report.errors ?? []).find((e: any) => e.level === "error" && !e.path);
        if (fatal) throw new Error(`Semgrep failed: ${String(fatal.message).slice(0, 250)}`);
        return report;
      };
      const first = await scan(Math.max(1, Math.min(4, availableParallelism() >> 1)), ["."]);
      // On a busy computer Semgrep gives up on parts of a file and then finds less, without an error. Those files get a second, calmer try.
      const rushed = outOfTime(first).slice(0, 40);
      if (rushed.length) progress(`own code: second try for ${rushed.length} file(s)`);
      const again = rushed.length ? await scan(1, rushed.map((f) => `./${f}`)).catch(() => undefined) : undefined;
      if (!again) return { ...first, unfinished: outOfTime(first) };
      const redone = new Set(rushed);
      return {
        results: [...first.results, ...again.results], paths: first.paths,
        errors: [...(first.errors ?? []).filter((e: any) => !e.path || !redone.has(clean(String(e.path)))), ...(again.errors ?? [])],
        unfinished: [...new Set([...outOfTime(first).filter((f) => !redone.has(f)), ...outOfTime(again)])],
      };
    });
    const seen = new Set<string>(report.paths.scanned.map(clean));
    for (const path of picked) {
      const file = relative(root, path).split(sep).join("/");
      if (!seen.has(file)) gaps.push({ file, reason: "not read by Semgrep" });
    }
    const troubled = (partial: boolean) => new Set<string>((report.errors ?? []).filter((e: any) => e.path && [e.type].flat()[0] === "PartialParsing" === partial).map((e: any) => clean(String(e.path))));
    const unfinished = new Set<string>(report.unfinished);
    for (const f of unfinished) gaps.push({ file: f, reason: "partly checked: some code was too complex for Semgrep to follow in the time allowed" });
    const failed = troubled(false);
    for (const f of failed) if (!unfinished.has(f)) gaps.push({ file: f, reason: "not fully checked: Semgrep could not read all of it" });
    // Skipping a few lines is normal for templates; in a program file it can hide a mistake.
    const partial = [...troubled(true)].filter((f) => !failed.has(f));
    for (const f of partial.filter((f) => !TEMPLATE.test(f))) gaps.push({ file: f, reason: "partly checked: Semgrep did not understand some lines" });
    const partly = partial.filter((f) => TEMPLATE.test(f)).length;

    // Several rules often fire on the same spot: keep the strongest one per kind of mistake.
    const best = new Map<string, CodeIssue & { code: string }>();
    const texts = new Map<string, Promise<string>>();
    const textOf = (file: string) => { if (!texts.has(file)) texts.set(file, readProjectFile(join(root, file)).catch(() => "")); return texts.get(file)!; };
    for (const r of report.results) {
      const m = r.extra?.metadata ?? {};
      if (m.category && m.category !== "security") continue;
      const text = await textOf(clean(String(r.path))), lines = text.split("\n").slice((r.start?.line ?? 1) - 1, r.end?.line ?? 1);
      const code = lines.join(" ").replace(/\s+/g, " ").trim() || `line ${r.start?.line}`;
      if (lines[0] && r.start?.line === r.end?.line) lines[0] = lines[0].slice(Math.max(0, (r.start?.col ?? 1) - 1));
      if (harmless(String(r.check_id), lines.join("\n"), text)) continue;
      const issue: CodeIssue & { code: string } = {
        id: "", code, rule: String(r.check_id).split(".").at(-1)!, kind: /tainted-filename$/.test(String(r.check_id)) ? "File Name from Visitor Input" : String([m.vulnerability_class ?? "Other"].flat()[0]), file: clean(String(r.path)), line: r.start?.line ?? 0,
        message: String(r.extra?.message ?? "").replace(/\s+/g, " ").trim(), ...rate(m, String(r.extra?.severity)),
      };
      if (/mutable-action-tag$/.test(issue.rule)) Object.assign(issue, { kind: "Unpinned Workflow Action", ...(/uses:\s*["']?(actions|github)\//.test(lines.join("\n")) ? { priority: "routine", sure: "hint" } : { priority: "planned" }) });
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
    return { issues, files: picked.length, generated, thirdParty, tests, partly, gaps };
  } finally {
    await rm(extra, { recursive: true, force: true });
  }
}
