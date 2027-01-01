import { lstat, readFile, realpath, writeFile } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { AcceptedRisks, addAccepted } from "./accepted.ts";
import { scanAi } from "./ai.ts";
import { badge } from "./badge.ts";
import { COMPARED, type Compat, type Step, checkPlan, worse } from "./compat.ts";
import { SURE, scanSource } from "./code.ts";
import { findEntrances, weight } from "./entrances.ts";
import { scanConfigFiles } from "./config.ts";
import { copiedIntoImage } from "./dockerfile.ts";
import { fixCommand } from "./fix.ts";
import { NotFound, cacheGet, cacheSet, mapLimit } from "./http.ts";
import { localImages, scanImageContents } from "./image.ts";
import {
  type Finding, type PackageResult, PRIORITIES, type Upgrade, checkPackages, cveRecord, epssScores, kevCatalog, newestAllowed, osvRecord, prioritise,
  registryInfo, releaseLine, resultKey, severityOf,
} from "./intel.ts";
import { type Collected, type Dep, type Gap, type Origin, collectDeps, isPrivateName, pyName, withSharedListings } from "./lockfiles.ts";
import { addPulled } from "./pulled.ts";
import { doubtfulNames, lookalike } from "./names.ts";
import { pepSatisfies } from "./ranges.ts";
import { type RuntimeResult, checkRuntimes, collectRuntimes } from "./runtimes.ts";
import { report } from "./progress.ts";
import { type Change, type Secret, TEST_FILE, nestedRepos, scanHistory, scanSecrets } from "./secrets.ts";
import { compareVersions } from "./versions.ts";
import { type Usage, findUsage } from "./usage.ts";
import { hasControl, plain, rel } from "./safe.ts";
import { VERSION } from "./version.ts";
import { LABEL, type Outcome, type Todo, cell, clip, gapLines, sortTodos, table, todoTable, urgency } from "./view.ts";

export const rootOf = async (path?: string) => {
  const root = await realpath(resolve(path ?? process.cwd()));
  if (hasControl(root)) throw new Error("the folder has control characters in its name");
  return root;
};

const inTest = (file: string) => (TEST_FILE.test(file) ? ", in a test file: may be a dummy value" : "");

const oneLine = (s: string) => plain(s, 2000);

function finding(f: Finding, full = false, isNew = false): string {
  const facts = [
    f.severity + (full && f.score !== undefined ? ` (CVSS ${f.score})` : ""),
    f.cves.length ? (f.epss === undefined ? "EPSS unknown" : `EPSS ${(f.epss * 100).toFixed(1)}%`) : "", f.fixed ? `fixed in ${f.fixed}` : "no fixed version listed",
  ];
  const lines = [`  - [${LABEL[f.priority]}] ${isNew ? "NEW " : ""}${f.id}${f.cves.length ? ` (${f.cves.join(", ")})` : ""}: ${f.summary}`, `    ${facts.filter(Boolean).join(", ")}. Why: ${f.reason}`];
  if (full) {
    if (f.vector || f.published) lines.push(`    ${[f.published && `published ${f.published}`, f.vector].filter(Boolean).join(", ")}`);
    if (f.kev) lines.push(`    CISA: listed ${f.kev.dateAdded}. ${clip(f.kev.action, 200)}`);
    if (f.references.length) lines.push(`    ${f.references.map(oneLine).join(" ")}`);
  }
  return lines.join("\n");
}

const isMajor = (r: PackageResult, u: Upgrade) => releaseLine(r.ecosystem, u.version) !== releaseLine(r.ecosystem, r.version);
const left = (u: Upgrade) => (u.remaining === undefined ? "not re-checked" : u.remaining ? `${u.remaining} known issue(s) left` : "re-checked: no known vulnerabilities");

function upgrade(r: PackageResult): string {
  if (r.findings.some((f) => f.malicious)) return "remove this package and rotate credentials it could have reached";
  if (!r.upgrade) return "no upgrade known";
  return `upgrade to ${r.upgrade.version} (${left(r.upgrade)}${isMajor(r, r.upgrade) ? ", major version change" : ""})`;
}

const SAFE: Record<Compat["state"], string> = { ok: "✅ No", limit: "⚠️ Your own limit", held: "⚠️ Old copy stays", conflict: "❌ Yes", unknown: "❔ Not checked" };
const compatWords = (c: Compat) => ({
  ok: `no conflicts${c.checked ? `, ${c.checked} requirement(s) checked` : ", nothing else here depends on it"}`, limit: "blocked by a limit in this project",
  held: "the upgrade would not reach every copy", conflict: "CONFLICT", unknown: "not fully checked",
})[c.state] + (c.notes.length ? `: ${c.notes.slice(0, 6).join("; ")}` : "");

/** Chooses one upgrade per package so that together they fit. Falls back to the smaller step when the full one clashes. */
async function plan(project: Collected, items: { r: PackageResult; dep: Dep }[], warnings: string[]): Promise<Map<string, { pick: Upgrade; compat: Compat; full?: Compat }>> {
  const choice = new Map(items.filter((i) => i.r.upgrade).map((i) => [resultKey(i.r), { ...i, pick: i.r.upgrade! }]));
  const steps = (): Step[] => [...choice.values()].map((c) => ({ dep: c.dep, version: c.pick.version }));
  let compat = await checkPlan(project, steps(), warnings);
  const full = new Map<string, Compat>();
  for (const [key, c] of choice) {
    const state = compat.get(key)!.state;
    if (c.r.smaller && (state === "conflict" || state === "held" || state === "limit")) { full.set(key, compat.get(key)!); c.pick = c.r.smaller; }
  }
  if (full.size) {
    const second = await checkPlan(project, steps(), warnings);
    let undone = false;
    for (const key of full.keys()) if (worse(second.get(key)!.state, full.get(key)!.state) >= 0) { choice.get(key)!.pick = choice.get(key)!.r.upgrade!; full.delete(key); undone = true; }
    compat = undone ? await checkPlan(project, steps(), warnings) : second;
  }
  return new Map([...choice].map(([key, c]) => [key, { pick: c.pick, compat: compat.get(key)!, ...(full.has(key) ? { full: full.get(key)! } : {}) }]));
}

function origin(o: Origin): string {
  if (o.expected && o.via?.length) return `${o.file}, pulled in by ${o.via.join(" > ")}: the version a new install gets`;
  if (o.expected) return `${o.file}: not installed here, this is the version a new install gets`;
  if (o.via?.length) return `${o.file}, pulled in by ${o.via.length > 5 ? [...o.via.slice(0, 2), "…", o.via.at(-1)].join(" > ") : o.via.join(" > ")}`;
  return `${o.file}${o.from ? `, version set by ${o.from}` : o.direct === true ? ", direct dependency" : o.direct === false ? ", indirect dependency" : ""}`;
}

function usageLine(u: Usage | undefined, indirect: boolean): string | undefined {
  if (!u?.supported) return undefined;
  if (u.total) return `  Used in: ${u.places.join(", ")}${u.total > u.places.length ? ` and ${u.total - u.places.length} more files` : ""}`;
  return `  Used in: no direct import found in this folder's code${indirect ? "; it can still run through the package that pulls it in" : ""}`;
}

interface LastScan { at: string; ids: string[] }
/** Compares with the previous scan of the same kind, and then remembers this one. */
async function sinceLast(kind: string, root: string, ids: Iterable<string>, remember: boolean): Promise<{ line?: string; change?: string; isNew: (id: string) => boolean }> {
  const key = `last:${kind}:${root}`, now = new Set(ids), last = (await cacheGet<LastScan>(key))?.value;
  if (remember) await cacheSet(key, { at: new Date().toISOString(), ids: [...now] } satisfies LastScan);
  if (!last) return { isNew: () => false };
  const before = new Set(last.ids), added = [...now].filter((i) => !before.has(i)).length, gone = [...before].filter((i) => !now.has(i)).length;
  const change = added || gone ? `${added} new, ${gone} no longer found` : undefined;
  return { line: `Since the last scan (${last.at.slice(0, 16).replace("T", " ")} UTC): ${change ?? "no changes"}`, ...(change ? { change } : {}), isNew: (id) => !before.has(id) };
}
const mark = (isNew: boolean) => (isNew ? "NEW " : "");
const changeOf = (a: { changed?: boolean; base?: string }): Change | undefined => (a.changed || a.base ? { ...(a.base ? { base: a.base } : {}) } : undefined);
export interface DepArgs { path?: string; limit?: number; include_dev?: boolean; detail?: "short" | "full"; package?: string }

export async function dependencies(a: DepArgs, remember = true): Promise<Outcome> {
  const root = await rootOf(a.path);
  const [project, accepted] = await Promise.all([collectDeps(root), AcceptedRisks.load(root)]);
  const { deps: all, gaps, files } = project;
  const warnings: string[] = [...accepted.warnings];
  const python = [...project.pythons.values()][0];
  await Promise.all(project.unresolved.map(async ({ file, name, spec, gap }) => {
    try {
      const version = await newestAllowed(name, spec, python);
      if (!version) return;
      gap.reason = `${name}: not pinned or installed here, so ${version} was checked, the version a new install gets today`;
      const same = all.find((d) => d.ecosystem === "PyPI" && pyName(d.name) === pyName(name) && d.version === version);
      if (same) same.origins.push({ file, manager: "pip", expected: true });
      else all.push({ ecosystem: "PyPI", name, version, origins: [{ file, manager: "pip", expected: true }] });
    } catch (e) { if (!(e instanceof NotFound)) warnings.push(`${name}: could not ask PyPI which version applies (${(e as Error).message})`); }
  }));
  await addPulled(project);
  const deps = a.include_dev === false ? all.filter((d) => !d.dev) : all;
  const full = a.detail === "full";
  const results = deps.length ? await checkPackages(deps, warnings, gaps) : new Map<string, PackageResult>();
  const where = new Map(deps.map((d) => [resultKey(d), d]));
  const idOf = (r: PackageResult, f: Finding) => `${r.ecosystem}|${r.name}|${f.id}`;
  const now = new Set([...results.values()].flatMap((r) => r.findings.map((f) => idOf(r, f))));

  // Something that is being exploited cannot be waved away.
  for (const r of results.values()) r.findings = r.findings.filter((f) => f.priority === "now" || !accepted.covers([f.id, ...f.cves], r.name, `${r.name} ${f.id}`));
  const sorted = [...results.values()].filter((r) => r.findings.length).sort((x, y) =>
    PRIORITIES.indexOf(x.findings[0]!.priority) - PRIORITIES.indexOf(y.findings[0]!.priority) || (y.findings[0]!.epss ?? 0) - (x.findings[0]!.epss ?? 0));
  const count = sorted.reduce((n, r) => n + r.findings.length, 0);
  const incomplete = gaps.length > 0;
  // Only packages the project asks for by name: nobody types the names of the others.
  const doubts = (await doubtfulNames(deps.filter((d) => d.origins.some((o) => o.direct !== false)))).filter((d) => !accepted.covers([`name-${d.dep.name}`], d.dep.name, `name of ${d.dep.name}`));
  const besides = accepted.used.length ? ` (besides ${accepted.used.length} accepted)` : "";

  let status: string;
  if (!deps.length) status = incomplete ? "NOT CHECKED: dependencies exist but none could be resolved" : "NOTHING TO CHECK: no dependency files found";
  else if (count) status = `VULNERABLE: ${count} issue(s) in ${sorted.length} of ${deps.length} packages${besides}${incomplete ? " (and part of the project was not checked)" : ""}`;
  else status = incomplete ? `INCOMPLETE: no known vulnerabilities in the ${deps.length} packages checked${besides}, but part of the project was not checked` : `CLEAN: no known vulnerabilities in ${deps.length} packages${besides}`;

  if (doubts.length) status += `; ${doubts.length} package name(s) to double-check`;
  const out = [status, `Scanned: ${root}`, `Files: ${files.slice(0, 20).join(", ") || "none"}${files.length > 20 ? ` and ${files.length - 20} more` : ""}`];
  if (project.skipped.length) out.push(`Left out, filled by a tool: ${project.skipped.slice(0, 10).join(", ")}${project.skipped.length > 10 ? ` and ${project.skipped.length - 10} more` : ""}`);
  if (a.include_dev === false && all.length > deps.length) out.push(`Left out on request: ${all.length - deps.length} development packages`);
  const since = await sinceLast(`dependencies:${a.include_dev !== false}`, root, now, remember && deps.length > 0);
  if (since.line) out.push(since.line);

  const matching = a.package ? sorted.filter((r) => r.name.toLowerCase() === a.package!.toLowerCase()) : sorted;
  if (a.package && !matching.length) out.push("", all.some((d) => d.name.toLowerCase() === a.package!.toLowerCase()) ? `${a.package}: no open vulnerabilities in the installed version` : `${a.package}: not found among this project's packages`);
  const shown = matching.slice(0, a.limit ?? 20);
  const venvs = [...new Set(shown.filter((r) => r.ecosystem === "PyPI").flatMap((r) => where.get(resultKey(r))!.origins.flatMap((o) => (o.manager === "venv" ? [join(root, o.file)] : [".venv", "venv", "env"].map((v) => join(root, dirname(o.file), v))))))];
  const [{ usage, skipped }, plans] = await Promise.all([findUsage(root, shown.map((r) => ({ ...r, namespaces: where.get(resultKey(r))!.namespaces })), venvs), plan(project, sorted.map((r) => ({ r, dep: where.get(resultKey(r))! })), warnings)]);
  if (skipped) warnings.push(`${skipped} source file(s) were too large, unreadable or over the limit, so "Used in" may be incomplete`);

  const todoOf = (r: PackageResult): Todo => {
    const d = where.get(resultKey(r))!, p = plans.get(resultKey(r)), top = r.findings[0]!;
    const malicious = r.findings.some((f) => f.malicious);
    const command = p && !malicious ? fixCommand(d.origins[0]!, r.name, p.pick.version, !!d.dev) : undefined;
    return {
      about: `${r.ecosystem}|${r.name.toLowerCase()}|${r.version}`, priority: top.priority, what: `${cell(r.name)} ${cell(r.version)}${d.dev ? " (dev)" : ""}${d.origins.every((o) => o.expected) ? " (new install)" : ""}`, why: `${r.findings.length} issue(s); ${cell(top.reason, 90)}`,
      fix: malicious ? "Remove it" : p ? `→ ${cell(p.pick.version)}${isMajor(r, p.pick) ? " (major)" : ""}${p.pick.remaining ? `, ${p.pick.remaining} issue(s) left` : ""}` : "No fix yet",
      safe: malicious || !p ? "–" : SAFE[p.compat.state] + (p.compat.state === "ok" || !p.compat.notes[0] ? "" : `: ${cell(p.compat.notes[0], 140)}`), ...(command ? { command } : {}),
    };
  };
  if (shown.length) out.push("", ...todoTable(shown.map((r) => { const { command: _, ...t } = todoOf(r); return t; }), 200));

  for (const r of shown) {
    const d = where.get(resultKey(r))!, p = plans.get(resultKey(r));
    const malicious = r.findings.some((f) => f.malicious);
    const max = full ? 100 : 3;
    out.push("", `${r.name} ${r.version} (${r.ecosystem}${d.dev ? ", dev only" : ""})`, ...d.origins.slice(0, full ? 20 : 3).map((o) => `  From: ${origin(o)}`));
    if (!full && d.origins.length > 3) out.push(`  From: and ${d.origins.length - 3} more files`);
    const used = usageLine(usage.get(`${r.ecosystem}|${r.name}`), d.origins.every((o) => o.direct === false));
    if (used) out.push(used);
    if (!p || malicious) out.push(`  Action: ${upgrade(r)}`);
    else {
      const small = p.pick === r.smaller;
      out.push(small ? `  Action: first upgrade to ${p.pick.version} (${left(p.pick)}, same release line)` : `  Action: ${upgrade(r)}`, `  Compatibility: ${compatWords(p.compat)}`);
      if (small) out.push(`  Later: ${upgrade(r)}. Now blocked: ${p.full!.notes.slice(0, 3).join("; ")}`);
      else if (r.smaller) out.push(`  Smaller step: ${r.smaller.version} (${left(r.smaller)}, same release line)`);
      for (const o of d.origins.slice(0, full ? 20 : 3)) {
        const command = fixCommand(o, r.name, p.pick.version, !!d.dev);
        if (command) out.push(`  Fix: ${command}`);
      }
    }
    out.push(...r.findings.slice(0, max).map((f) => finding(f, full, since.isNew(idOf(r, f)))));
    if (r.findings.length > max) out.push(`  - and ${r.findings.length - max} lower-priority issue(s)${full ? "" : `; use detail "full" with package "${r.name}" to see them`}`);
  }
  if (matching.length > shown.length) out.push("", `${matching.length - shown.length} more vulnerable package(s) not shown; raise "limit" to see them.`);
  if (shown.length) out.push("", COMPAT_NOTE);
  if (doubts.length) out.push("", "Names to double-check, because fake packages often copy a well-known name with a small change:", ...doubts.map((d) => `  - ${plain(d.dep.name, 200)} (${d.dep.ecosystem}) looks like ${d.like}. If this is the package you meant, accept it as name-${plain(d.dep.name, 200)}`));
  if (accepted.used.length) out.push("", "Accepted risks:", ...accepted.used.map((u) => `  - ${u}`));
  if (incomplete) out.push("", "Not checked:", ...gapLines(gaps));
  if (warnings.length) out.push("", "Warnings:", ...[...new Set(warnings)].slice(0, 10).map((w) => `  - ${w}`));
  const places = sorted.flatMap((r) => r.findings.map((f) => ({ rule: f.id, id: idOf(r, f), file: where.get(resultKey(r))!.origins[0]!.file, message: `${r.name} ${r.version}: ${f.summary || f.id}${f.fixed ? `. Fixed in ${f.fixed}` : ""}`, priority: f.priority })));
  return { text: out.join("\n"), places, ...(since.change ? { since: since.change } : {}), todos: [...sorted.map(todoOf), ...doubts.map((d): Todo => ({ priority: "review", what: `Name of ${cell(d.dep.name)}`, why: `Looks like the well-known ${cell(d.like)}`, fix: "Check that this is the package you meant", safe: "–" }))], accepted: accepted.used, gaps, warnings, notes: deps.length || gaps.length ? [] : ["Dependencies: no dependency files were found. Libraries that were copied into the project by hand, or loaded from another website, are not checked."] };
}

const COMPAT_NOTE = "Compatibility is judged from the requirements packages publish, with all upgrades applied together. It does not show changed behaviour: run the tests after each upgrade.";

export const scanDependencies = async (a: DepArgs, remember = true) => (await dependencies(a, remember)).text;

export async function checkPackage(a: { ecosystem: string; name: string; version?: string; path?: string }): Promise<string> {
  const { ecosystem, name } = a;
  if (isPrivateName(name)) throw new Error(`${name} is listed in REPOGUARD_PRIVATE_PACKAGES, so nothing was sent to public services`);
  const out: string[] = [];
  const concerns: string[] = [];
  const warnings: string[] = [];
  let version = a.version?.replace(/^v(?=\d)/, "");
  {
    const info = await registryInfo(ecosystem, name, version);
    const like = lookalike(ecosystem, name);
    if (!info) return `DO NOT INSTALL: ${name} does not exist on ${ecosystem}. The name may be misspelled or invented; someone could register it later with malicious code.${like ? ` Did you mean ${like}?` : ""}`;
    if ((await doubtfulNames([{ ecosystem, name }])).length) concerns.push(`the name looks like the well-known package ${like}; fake packages often do that, so make sure this is the one you mean`);
    // The index used for the other ecosystems can lag behind, and Go also accepts versions that are only a commit.
    if (version && !info.version && ecosystem !== "npm" && ecosystem !== "PyPI") concerns.push(`version ${version} is not in the public package index; it may be very new, or it may not exist. Latest known is ${info.latest}`);
    else if (version && !info.version) return `DO NOT INSTALL: ${name} exists on ${ecosystem}, but version ${version} does not. Latest is ${info.latest}.`;
    version = info.version ?? version;
    const age = (d?: string) => (d ? (Date.now() - Date.parse(d)) / 86_400_000 : Infinity);
    if (age(info.firstPublished) < 30) concerns.push(`the package is only ${Math.floor(age(info.firstPublished))} day(s) old`);
    if (age(info.published) < 3) concerns.push(`this version was published less than 3 days ago; most hijacked releases are caught in the first days`);
    concerns.push(...info.notes);
    out.push(`Latest: ${info.latest}. This version published: ${info.published?.slice(0, 10) ?? "unknown"}. Package since: ${info.firstPublished?.slice(0, 10) ?? "unknown"}`);
  }
  if (!version) throw new Error(`no version of ${name} found`);
  const r = [...(await checkPackages([{ ecosystem, name, version }], warnings)).values()][0];
  let fits: Compat | undefined;
  if (a.path && COMPARED.includes(ecosystem)) {
    const project = await collectDeps(await rootOf(a.path));
    const norm = (n: string) => (ecosystem === "PyPI" ? pyName(n) : ecosystem === "Packagist" ? n.toLowerCase() : n);
    const members = project.deps.filter((d) => d.ecosystem === ecosystem);
    const dep = members.find((d) => norm(d.name) === norm(name)) ?? { ecosystem, name, version: "none", origins: members[0]?.origins.slice(0, 1).map((o) => ({ file: o.file, manager: o.manager })) ?? [] };
    fits = (await checkPlan(project, [{ dep, version }], warnings)).get(resultKey(dep))!;
    out.push(members.length ? `Compatibility with this project (${dep.version === "none" ? "not installed yet" : `now ${dep.version}`}): ${compatWords(fits)}` : "Compatibility with this project: no installed packages found to compare with");
    if (fits.state === "conflict") concerns.push("it conflicts with packages in this project");
  }
  const status = r?.findings.some((f) => f.malicious) ? "DO NOT INSTALL" : r ? "VULNERABLE" : concerns.length ? "CAUTION" : "OK";
  const head = `${status}: ${name} ${version} (${ecosystem})${r ? `, ${r.findings.length} known issue(s)` : ", no known vulnerabilities"}`;
  if (concerns.length) out.push("Points to weigh:", ...concerns.map((c) => `  - ${c}`));
  if (r) out.push(`Action: ${upgrade(r)}`, ...r.findings.slice(0, 10).map((f) => finding(f)));
  if (warnings.length) out.push("Warnings:", ...warnings.map((w) => `  - ${plain(w, 500)}`));
  return [head, ...out].join("\n");
}

export async function explainVulnerability(a: { id: string }): Promise<string> {
  const id = a.id.trim().replace(/^(cve|ghsa|mal|pysec|go|rustsec)-/i, (m) => m.toUpperCase());
  const warnings: string[] = [];
  const attempt = async <T>(label: string, p: Promise<T>): Promise<T | undefined> => {
    try { return await p; } catch (e) {
      if (!(e instanceof NotFound)) warnings.push(`${label} unavailable (${(e as Error).message})`);
      return undefined;
    }
  };
  const osv = await attempt("OSV", osvRecord(id));
  const cve = id.startsWith("CVE-") ? id : (osv?.aliases ?? []).find((x: string) => x.startsWith("CVE-"));
  const ghsa = id.startsWith("GHSA-") ? undefined : (osv?.aliases ?? []).find((x: string) => x.startsWith("GHSA-"));
  const record = cve ? await attempt("CVE.org", cveRecord(cve)) : undefined;
  if (!osv && !record) {
    if (warnings.length) throw new Error(`Could not look up ${id}: ${warnings.join("; ")}`);
    return `NOT FOUND: ${id} is in neither OSV nor CVE.org. Check the ID; it may be reserved, rejected or invented.`;
  }
  const [advisory, kev, epss] = await Promise.all([
    ghsa ? attempt("OSV advisory", osvRecord(ghsa)) : undefined,
    cve ? kevCatalog(warnings) : undefined, cve ? epssScores([cve], warnings) : new Map<string, number>(),
  ]);
  const best = advisory ?? osv;
  const cna = record?.containers?.cna;
  const containers = [cna, ...(record?.containers?.adp ?? [])].filter(Boolean);
  const metrics = containers.flatMap((c: any) => c.metrics ?? []);
  const cvss = ["cvssV4_0", "cvssV3_1", "cvssV3_0"].map((k) => metrics.find((m: any) => m[k])?.[k]).find(Boolean);
  const ssvc = metrics.find((m: any) => m.other?.type === "ssvc")?.other?.content?.options?.map((o: any) => Object.entries(o).map(([k, v]) => `${k}: ${v}`).join()).join(", ");
  let severity = best ? severityOf(best) : "unknown";
  if (severity === "unknown" && cvss?.baseSeverity) severity = String(cvss.baseSeverity).toLowerCase() as typeof severity;
  const entry = cve ? kev?.get(cve) : undefined;
  const score = cve ? epss.get(cve) : undefined;
  const p = prioritise({ malicious: id.startsWith("MAL-"), kev: entry, epss: score, severity });

  const out = [
    `${[...new Set([id, cve, ghsa].filter(Boolean))].join(" / ")}: ${clip(best?.summary ?? cna?.title ?? "", 200)}`,
    `Priority: ${LABEL[p.priority]} (${p.reason})`,
    `Severity: ${severity}${cvss ? `, CVSS ${cvss.version} ${cvss.baseScore} ${cvss.vectorString}` : ""}`,
  ];
  if (cve) out.push(
    `Known exploited: ${entry ? `YES, CISA KEV since ${entry.dateAdded}. Required action: ${clip(entry.action, 250)}` : kev ? "not in CISA KEV" : "UNKNOWN (KEV unavailable)"}`,
    `EPSS: ${score === undefined ? "UNKNOWN" : `${(score * 100).toFixed(1)}% chance of exploitation within 30 days`}`);
  if (ssvc) out.push(`CISA SSVC: ${ssvc}`);
  if (record?.cveMetadata?.state === "REJECTED") out.push("State: REJECTED by the CVE program");
  if (best?.withdrawn) out.push(`Withdrawn: ${best.withdrawn}`);
  out.push(`Description (third-party text): ${clip(best?.details ?? cna?.descriptions?.find((d: any) => d.lang?.startsWith("en"))?.value, 900)}`);
  const affected = (best?.affected ?? []).filter((x: any) => x.package).slice(0, 12).map((x: any) => {
    const ranges = (x.ranges ?? []).filter((r: any) => r.type !== "GIT").map((r: any) => r.events.map((e: any) => Object.entries(e).map(([k, v]) => `${k} ${v}`).join()).join(", "));
    return `  - ${x.package.ecosystem} ${x.package.name}: ${ranges.join(" | ") || "see references"}`;
  });
  if (affected.length) out.push("Affected packages:", ...affected);
  else if (cna?.affected?.length) out.push(`Affected products: ${cna.affected.slice(0, 8).map((x: any) => `${x.vendor ?? ""} ${x.product ?? ""}`.trim()).join("; ")}`);
  const refs = (best?.references ?? cna?.references ?? []).slice(0, 6).map((r: any) => `  - ${r.url}`);
  if (refs.length) out.push("References:", ...refs);
  if (warnings.length) out.push("Warnings:", ...warnings.map((w) => `  - ${plain(w, 500)}`));
  return out.join("\n");
}

export async function secrets(a: { path?: string; limit?: number; history?: boolean | "auto"; changed?: boolean; base?: string }, remember = true): Promise<Outcome> {
  const change = changeOf(a);
  if (change) { if (a.history === true) throw new Error("choose either changed files or the git history, not both"); a = { ...a, history: false }; }
  const root = await rootOf(a.path);
  const nested = await nestedRepos(root);
  const missed: Gap[] = [];
  // On "auto", a folder without git simply has no history; any other failure is reported as a gap.
  const historyOf = async (dir: string) => {
    const at = rel(root, dir);
    try {
      const h = await scanHistory(dir);
      return { ...h, secrets: h.secrets.map((s) => ({ ...s, file: at ? `${at}/${s.file}` : s.file })), gaps: h.gaps.map((g) => ({ ...g, file: at ? `git history of ${at}` : g.file })) };
    } catch (e) {
      const none = /not a git repository/i.test((e as Error).message);
      if (a.history === true && !nested.length) throw e;
      if (!none) missed.push({ file: at ? `git history of ${at}` : "git history", reason: clip((e as Error).message, 200) });
      return undefined;
    }
  };
  const [scan, histories, accepted] = await Promise.all([scanSecrets(root, nested, change), a.history ? mapLimit([root, ...nested], 3, historyOf) : [], AcceptedRisks.load(root)]);
  const { scanned, scope, gaps } = scan;
  const read = (histories as (Awaited<ReturnType<typeof scanHistory>> | undefined)[]).filter((h) => h !== undefined);
  const past = read.length ? { secrets: read.flatMap((h) => h.secrets), commits: read.reduce((n, h) => n + h.commits, 0), gaps: read.flatMap((h) => h.gaps) } : undefined;
  gaps.push(...missed);
  const current = new Set(scan.secrets.map((s) => s.mark));
  const idOf = (s: Secret) => `secret-${s.mark.slice(0, 8)}`;
  const open = <T extends Secret>(list: T[]) => list.filter((s) => !accepted.covers([idOf(s)], s.file, `${s.file}:${s.line} ${s.rule}`));
  const deleted = open(past?.secrets.filter((s) => !current.has(s.mark)) ?? []);
  const found = open(scan.secrets);
  if (past) gaps.push(...past.gaps);
  const spot = (s: Secret) => `${idOf(s)}|${s.file}`;
  const since = change ? undefined : await sinceLast(`secrets:${!!past}`, root, [...scan.secrets, ...(past?.secrets.filter((s) => !current.has(s.mark)) ?? [])].map(spot), remember);
  const total = found.length + deleted.length;
  const limit = a.limit ?? 50;
  const where = `${scanned} ${change ? "changed " : ""}files${past ? ` and ${past.commits} commits` : ""}`;
  const besides = accepted.used.length ? ` (besides ${accepted.used.length} accepted)` : "";
  const rows = [...found.map((s) => ({ s, commit: "" })), ...deleted.map((s) => ({ s, commit: `${s.commit}, ${s.date}` }))];
  const out = [
    total && rows.every(({ s }) => inTest(s.file)) ? `REVIEW: ${total} possible secret(s) in ${where}, all in test files${besides}` : total ? `FOUND: ${total} possible secret(s) in ${where}${besides}` : !scanned && !past?.commits ? (gaps.length ? "NOT CHECKED: no file could be read" : change ? "NOTHING TO CHECK: no readable files changed" : "NOTHING TO CHECK: no readable files found") : `NONE FOUND in ${where}${besides}${gaps.length ? " (some parts were skipped)" : ""}`,
    `Scanned: ${root}${nested.length ? ` and ${nested.length} git repositories inside it` : ""}`, `Scope: ${past ? scope.replace("; git history not scanned", "; all commits in git history") : scope}`,
  ];
  if (since?.line) out.push(since.line);
  if (rows.length) out.push("", ...table(["Place", "Type", "Still in the files?", "Note", "Id"], rows.slice(0, limit).map(({ s, commit }) => [
    mark(!!since?.isNew(spot(s))) + cell(`${s.file}:${s.line}`), s.rule, commit ? `No, only in history (commit ${commit})` : "Yes", `${cell(s.hint)}${inTest(s.file)}`, idOf(s)])));
  if (rows.length > limit) out.push("", `${rows.length - limit} more; raise "limit" to see them.`);
  if (total) out.push("", "If a real secret was ever committed or shared, rotate it: deleting the line does not remove it from git history.");
  if (accepted.used.length) out.push("Accepted risks:", ...accepted.used.map((u) => `  - ${u}`));
  if (gaps.length) out.push("Not checked:", ...gapLines(gaps));
  if (accepted.warnings.length) out.push("Warnings:", ...accepted.warnings.map((w) => `  - ${w}`));
  // One row per secret however often it is repeated, and one row per test file.
  const groups = [...Map.groupBy(rows, ({ s }) => (inTest(s.file) ? `test|${s.file}` : s.mark)).values()];
  const todos = groups.map((g): Todo => {
    const { s, commit } = g[0]!;
    const test = !!inTest(s.file), kinds = [...new Set(g.map((x) => x.s.rule))];
    const place = `${s.file}:${s.line}`;
    return {
      priority: test ? "review" : "soon", what: test ? `${kinds.join(", ")} in ${cell(g.length > 1 ? s.file : place)}${g.length > 1 ? ` (${g.length} places)` : ""}` : `${s.rule} in ${cell(place)}${g.length > 1 ? ` and ${g.length - 1} more place(s), same value` : ""}`,
      why: commit ? `Deleted, but still in git history (${commit})` : test ? "In a test file, may be a dummy value" : "Readable by anyone with the code",
      fix: test ? "Check that it is not used for real" : "If real: rotate it, then move it out of the code", safe: "–",
    };
  });
  const places = rows.map(({ s, commit }) => ({ rule: `secret-${s.rule.toLowerCase().replace(/\W+/g, "-")}`, id: idOf(s), file: s.file, line: s.line, message: `${s.rule} (${s.hint})${commit ? `, deleted but still in git history: ${commit}` : ""}`, priority: inTest(s.file) ? "review" as const : "soon" as const }));
  return { text: out.join("\n"), places, ...(since?.change ? { since: since.change } : {}), todos, accepted: accepted.used, gaps, warnings: accepted.warnings };
}
export const scanSecretsTool = async (a: Parameters<typeof secrets>[0]) => (await secrets(a)).text;

export async function runtimes(a: { path?: string }, remember = true): Promise<Outcome> {
  const root = await rootOf(a.path);
  const accepted = await AcceptedRisks.load(root);
  const { runtimes: list, gaps } = await collectRuntimes(root);
  const idOf = (r: RuntimeResult) => `eol-${r.product}-${r.release}`;
  const judged = await checkRuntimes(list, gaps), spot = (r: RuntimeResult) => `${idOf(r)}|${r.state}|${r.file}`;
  const since = await sinceLast("runtimes", root, judged.filter((r) => r.state !== "supported").map(spot), remember && judged.length > 0);
  const results = judged.filter((r) => r.state === "supported" || !accepted.covers([idOf(r)], r.file, `${r.product} ${r.release} in ${r.file}`));
  const ended = results.filter((r) => r.state === "ended"), ending = results.filter((r) => r.state === "ending");
  const also = gaps.length ? " (and part was not checked)" : "";
  const besides = accepted.used.length ? ` (besides ${accepted.used.length} accepted)` : "";
  const status = ended.length ? `END OF LIFE: ${ended.length} of ${results.length} versions no longer get regular security updates${besides}${also}`
    : ending.length ? `ENDING SOON: ${ending.length} of ${results.length} versions lose support within 6 months${besides}${also}`
    : results.length ? (gaps.length ? `INCOMPLETE: the ${results.length} versions checked are supported${besides}, but part was not checked` : `SUPPORTED: all ${results.length} versions get security updates${besides}`)
    : gaps.length || accepted.used.length ? `NOT CHECKED: no version left to judge${besides}` : "NOTHING TO CHECK: no Dockerfile, compose, workflow or version files found";
  const support = (r: RuntimeResult) => (r.state === "supported" ? `supported${r.eolFrom ? ` until ${r.eolFrom}` : ""}` : `support ${r.state === "ended" ? "ended" : "ends"} ${r.eolFrom ?? "(date unknown)"}${r.extended ? ", extended or paid support may exist" : ""}`);
  const dot = { ended: "🟠", ending: "🟡", supported: "🟢" };
  const out = [status, `Scanned: ${root}`, ...(since.line ? [since.line] : [])];
  if (results.length) out.push("", ...table(["", "Software", "Where", "Support", "Supported now"], results.slice(0, 60).map((r) => [dot[r.state], `${mark(r.state !== "supported" && since.isNew(spot(r)))}${r.product} ${cell(r.release)}`, cell(`${r.file} (${r.shown})`), support(r), r.state === "supported" ? "" : r.supported.join(", ") || "none"])));
  if (results.length > 60) out.push("", `${results.length - 60} more not shown.`);
  if (accepted.used.length) out.push("", "Accepted risks:", ...accepted.used.map((u) => `  - ${u}`));
  if (gaps.length) out.push("", "Not checked:", ...gapLines(gaps));
  if (accepted.warnings.length) out.push("", "Warnings:", ...accepted.warnings.map((w) => `  - ${w}`));
  const todos = [...ended, ...ending].map((r): Todo => ({ priority: r.state === "ended" ? "planned" : "routine", what: `${r.product} ${cell(r.release)} in ${cell(r.file)}`, why: cell(support(r)), fix: `→ one of ${r.supported.filter((v) => v !== r.release).join(", ") || "none"}`, safe: "❔ Not checked" }));
  const places = [...ended, ...ending].map((r) => ({ rule: idOf(r), id: idOf(r), file: r.file, message: `${r.product} ${r.release} (${r.shown}): ${support(r)}`, priority: r.state === "ended" ? "planned" as const : "routine" as const }));
  return { text: out.join("\n"), places, ...(since.change ? { since: since.change } : {}), todos, accepted: accepted.used, gaps };
}
export const scanRuntimes = async (a: { path?: string }) => (await runtimes(a)).text;

export async function config(a: { path?: string; limit?: number }, remember = true): Promise<Outcome> {
  const root = await rootOf(a.path);
  const [r, copied, accepted] = await Promise.all([scanConfigFiles(root), copiedIntoImage(root), AcceptedRisks.load(root)]);
  const prio = (s: string) => (({ critical: "soon", high: "planned", unknown: "review" } as const)[s as "critical"] ?? "routine");
  // Without Trivy half of the check is missing, and comparing with a full one would call everything solved.
  const since = await sinceLast("config", root, typeof r === "string" ? [] : [...r.issues.map((i) => `${i.mark}|${i.file}`), ...copied.found.map((c) => `copy-${c.name}|${c.dockerfile}`)], remember && typeof r !== "string");
  const fresh = (id: string, file: string) => typeof r !== "string" && since.isNew(`${id}|${file}`);
  const wide = new Set<string>();
  const trivyIssues = typeof r === "string" ? [] : r.issues.filter((i) => {
    if (accepted.covers([i.mark], i.file, `${i.mark} in ${i.file}`)) return false;
    if (!accepted.covers([i.id], i.file, `${i.id} in ${i.file}`)) return true;
    wide.add(`Accepted risk ${plain(i.id, 100)} covers every place in ${plain(i.file, 200)}, also mistakes added later. Accepting the id of one place, such as ${plain(i.mark, 120)}, is safer`);
    return false;
  })
    .map((i) => ({ priority: prio(i.severity) as Todo["priority"], file: i.file, line: i.line, place: `${i.file}${i.line ? `:${i.line}` : ""}`, problem: i.title || i.message, fix: i.fix || "see the rule", rule: i.id, id: i.mark }));
  const copies = copied.found.filter((c) => !accepted.covers([`copy-${c.name}`], c.dockerfile, `${c.name} copied by ${c.dockerfile}`))
    .map((c) => ({ priority: c.priority, file: c.dockerfile, line: undefined as number | undefined, place: c.dockerfile, problem: `${c.name} is copied into the image; it ${c.why}`, fix: `Add ${c.name} to ${c.ignoreFile} and rebuild`, rule: `copy-${c.name}`, id: `copy-${c.name}` }));
  const issues = [...copies, ...trivyIssues].sort((x, y) => PRIORITIES.indexOf(x.priority) - PRIORITIES.indexOf(y.priority));
  const gaps = [...copied.gaps, ...(typeof r === "string" ? [] : r.gaps)].filter((g, i, l) => l.findIndex((x) => x.file === g.file && x.reason === g.reason) === i);
  const files = typeof r === "string" ? copied.dockerfiles : Math.max(r.files, copied.dockerfiles);
  accepted.warnings.push(...wide);
  const besides = accepted.used.length ? ` (besides ${accepted.used.length} accepted)` : "";
  const missing = typeof r === "string" ? r : "";
  const status = issues.length ? `MISCONFIGURED: ${issues.length} issue(s) in ${files} file(s)${besides}${missing || gaps.length ? " (and part was not checked)" : ""}`
    : missing ? `NOT CHECKED: ${missing}` : gaps.length ? `INCOMPLETE: no configuration mistakes in the ${files} file(s) checked${besides}, but part was not checked` : files ? `CLEAN: no open configuration mistakes in ${files} file(s)${besides}` : "NOTHING TO CHECK: no Terraform, Dockerfile, Kubernetes or similar files found";
  const out = [status, `Scanned: ${root}`, ...(since.line && typeof r !== "string" ? [since.line] : [])];
  const limit = a.limit ?? 25;
  if (issues.length) out.push("", ...table(["Urgency", "Place", "Problem", "Fix", "Id"], issues.slice(0, limit).map((i) => [urgency(i.priority), mark(fresh(i.id, i.file)) + cell(i.place), cell(i.problem), cell(i.fix), cell(i.id)])));
  if (issues.length > limit) out.push("", `${issues.length - limit} more; raise "limit" to see them.`);
  if (accepted.used.length) out.push("", "Accepted risks:", ...accepted.used.map((u) => `  - ${u}`));
  if ((missing && issues.length) || gaps.length) out.push("", "Not checked:", ...(missing && issues.length ? [`  - ${missing}`] : []), ...gapLines(gaps));
  if (accepted.warnings.length) out.push("", "Warnings:", ...accepted.warnings.map((w) => `  - ${w}`));
  return {
    places: issues.map((i) => ({ rule: i.rule, id: i.id, file: i.file, ...(i.line ? { line: i.line } : {}), message: `${i.problem}. ${i.fix}`, priority: i.priority })), ...(since.change && !missing ? { since: since.change } : {}),
    text: out.join("\n"), accepted: accepted.used, gaps: [...(missing ? [{ file: "configuration", reason: missing }] : []), ...gaps], warnings: accepted.warnings,
    todos: issues.map((i) => ({ priority: i.priority, what: cell(i.place), why: cell(i.problem, 120), fix: cell(i.fix, 120), safe: "–" })),
  };
}
export const scanConfig = async (a: { path?: string; limit?: number }) => (await config(a)).text;

const CODE_NOTE = "These are suspicious patterns, not proven mistakes. Read the code at each place, and judge whether a visitor can really reach it, before changing anything.";

export async function code(a: { path?: string; limit?: number; weak?: boolean; changed?: boolean; base?: string }, remember = true): Promise<Outcome> {
  const root = await rootOf(a.path);
  const change = changeOf(a);
  const [r, accepted] = await Promise.all([scanSource(root, (f) => !!inTest(f), change), AcceptedRisks.load(root)]);
  if (typeof r === "string") return { text: `NOT CHECKED: ${r}`, todos: [], accepted: [], gaps: [{ file: "own code", reason: r }] };
  const since = change ? undefined : await sinceLast("code", root, r.issues.filter((i) => i.sure !== "hint").map((i) => i.id), remember && r.files > 0);
  const open = r.issues.filter((i) => !accepted.covers([i.id], i.file, `${i.kind} in ${i.file}:${i.line}`))
    .sort((x, y) => SURE.indexOf(x.sure) - SURE.indexOf(y.sure) || PRIORITIES.indexOf(x.priority) - PRIORITIES.indexOf(y.priority) || x.file.localeCompare(y.file) || x.line - y.line);
  const likely = open.filter((i) => i.sure === "likely").length, possible = open.filter((i) => i.sure === "possible").length, hints = open.length - likely - possible;
  const besides = accepted.used.length ? ` (besides ${accepted.used.length} accepted)` : "";
  const status = !r.files ? `NOTHING TO CHECK: no source code ${change ? "changed" : "found"}`
    : likely ? `SUSPICIOUS CODE: ${likely} likely mistake(s) and ${possible} place(s) to look at in ${r.files} files${besides}`
    : possible ? `REVIEW: no likely mistakes, ${possible} place(s) to look at in ${r.files} files${besides}`
    : r.gaps.length ? `INCOMPLETE: no likely mistakes in ${r.files} files${besides}, but part was not checked` : `CLEAN: no likely mistakes in ${r.files} files${besides}`;
  const out = [status, `Scanned: ${root}`, ...(change ? [`Scope: only files changed since ${a.base ? `the split from ${a.base}` : "the last commit"}, staged or not`] : []), ...(since?.line ? [since.line] : [])];
  const left = [r.thirdParty && `${r.thirdParty} third-party file(s) in vendor or node_modules`, r.generated && `${r.generated} generated or minified file(s)`, r.tests && `${r.tests} test file(s)`].filter(Boolean);
  if (left.length) out.push(`Left out: ${left.join(", ")}`);
  if (r.partly) out.push(`Read partly: ${r.partly} template file(s) in which Semgrep skipped some lines`);
  if (r.reused) out.push(`Unchanged: ${r.reused} of ${r.files} files are the same as in a scan less than a day ago, so that result was used`);
  if (r.native) out.push("C and C++: most memory mistakes, such as writing past the end, cannot be found this way, so finding none says little. Also use compiler warnings, clang-tidy or AddressSanitizer.");
  if (hints && !a.weak) out.push(`Weak hints: ${hints}, usually harmless and not listed; ask for them with "weak"`);
  const issues = a.weak ? open : open.filter((i) => i.sure !== "hint");
  const limit = a.limit ?? 30;
  const rows = [...Map.groupBy(issues, (i) => `${i.sure}|${i.priority}|${i.rule}|${i.file}`).values()];
  if (rows.length) out.push("", ...table(["Urgency", "Kind", "Place", "Explanation", "Id"], rows.slice(0, limit).map((g) => {
    const i = g[0]!;
    return [urgency(i.priority), `${cell(i.kind)}${{ likely: "", possible: " (possible)", hint: " (weak hint)" }[i.sure]}`, mark(i.sure !== "hint" && g.some((x) => !!since?.isNew(x.id))) + cell(`${i.file}:${g.map((x) => x.line).join(", ")}`), cell(i.message, 260), g.length > 1 ? g.map((x) => `${x.line}: ${cell(x.id)}`).join(", ") : cell(i.id)];
  })));
  if (rows.length > limit) out.push("", `${rows.length - limit} more row(s); raise "limit" to see them.`);
  if (issues.length) out.push("", CODE_NOTE);
  if (accepted.used.length) out.push("", "Accepted risks:", ...accepted.used.map((u) => `  - ${u}`));
  if (r.gaps.length) out.push("", "Not checked:", ...gapLines(r.gaps));
  if (accepted.warnings.length) out.push("", "Warnings:", ...accepted.warnings.map((w) => `  - ${w}`));
  // Likely mistakes: a row per kind and file. Possible ones: one row per kind. Weak hints never become work.
  const groups = [...Map.groupBy(open.filter((i) => i.sure !== "hint"), (i) => (i.sure === "likely" ? `${i.priority}|${i.kind}|${i.file}` : `${i.priority}|${i.kind}`)).values()];
  const todos = groups.map((g): Todo => {
    const i = g[0]!, files = new Set(g.map((x) => x.file)).size, sure = i.sure === "likely";
    const where = files === 1 ? `${cell(i.file)}:${[...new Set(g.map((x) => x.line))].slice(0, 4).join(", ")}${g.length > 4 ? ` and ${g.length - 4} more` : ""}` : `${g.length} places in ${files} files`;
    return {
      priority: i.priority, what: sure ? `${cell(i.kind)} in ${where}` : `Possible ${cell(i.kind)}: ${where}`,
      why: cell(i.message, 130), fix: sure ? "Read the code, then fix it" : "Read the code first; often a false alarm", safe: "–",
    };
  });
  const places = open.filter((i) => i.sure !== "hint").map((i) => ({ rule: `code-${i.rule}`, id: i.id, file: i.file, line: i.line, message: `${i.sure === "likely" ? "" : "Possible "}${i.kind}: ${i.message}`, priority: i.priority }));
  return { text: out.join("\n"), places, ...(since?.change ? { since: since.change } : {}), todos, accepted: accepted.used, gaps: r.gaps, warnings: accepted.warnings };
}
export const scanCode = async (a: Parameters<typeof code>[0]) => (await code(a)).text;

export async function ai(a: { path?: string; limit?: number }, remember = true): Promise<Outcome> {
  const root = await rootOf(a.path);
  const [r, accepted] = await Promise.all([scanAi(root), AcceptedRisks.load(root)]);
  const since = await sinceLast("ai", root, r.issues.map((i) => i.id), remember && r.files > 0);
  const open = r.issues.filter((i) => !accepted.covers([i.id], i.file, `${i.title} in ${i.file}:${i.line}`)).sort((x, y) => PRIORITIES.indexOf(x.priority) - PRIORITIES.indexOf(y.priority));
  const besides = accepted.used.length ? ` (besides ${accepted.used.length} accepted)` : "";
  const status = !r.files ? (r.gaps.length ? "NOT CHECKED: AI settings exist but could not be read" : "NOTHING TO CHECK: no AI settings or instructions found")
    : open.length ? `RISKY AI SETTINGS: ${open.length} item(s) in ${new Set(open.map((i) => i.file)).size} of ${r.files} files${besides}`
    : r.gaps.length ? `INCOMPLETE: nothing risky in ${r.files} files${besides}, but part was not checked` : `CLEAN: nothing risky in ${r.files} file(s) with AI settings or instructions${besides}`;
  const out = [status, `Scanned: ${root}`, ...(r.files && since.line ? [since.line] : [])], limit = a.limit ?? 30;
  if (open.length) out.push("", ...table(["Urgency", "What", "Place", "Explanation", "What to do", "Id"], open.slice(0, limit).map((i) => [urgency(i.priority), mark(since.isNew(i.id)) + cell(i.title), cell(`${i.file}:${i.line}`), cell(i.message, 260), cell(i.fix), cell(i.id)])));
  if (open.length > limit) out.push("", `${open.length - limit} more item(s); raise "limit" to see them.`);
  // Listed even when nothing is wrong: this is what runs without anyone typing a command.
  if (r.starts.length) out.push("", "Started or contacted by AI tools and editors in this project:", "", ...table(["File", "When", "Command or address"], r.starts.slice(0, 40).map((s) => [cell(s.file), cell(s.when, 80), cell(s.command, 200)])), ...(r.starts.length > 40 ? ["", `${r.starts.length - 40} more not shown`] : []));
  if (accepted.used.length) out.push("", "Accepted risks:", ...accepted.used.map((u) => `  - ${u}`));
  if (r.gaps.length) out.push("", "Not checked:", ...gapLines(r.gaps));
  if (accepted.warnings.length) out.push("", "Warnings:", ...accepted.warnings.map((w) => `  - ${w}`));
  return {
    text: out.join("\n"), ...(since.change ? { since: since.change } : {}), accepted: accepted.used, gaps: r.gaps, warnings: accepted.warnings,
    todos: open.map((i): Todo => ({ priority: i.priority, what: `${cell(i.title)}: ${cell(i.file)}:${i.line}`, why: cell(i.message, 150), fix: cell(i.fix), safe: "–" })),
    places: open.map((i) => ({ rule: i.rule, id: i.id, file: i.file, line: i.line, message: `${i.title}: ${i.message}`, priority: i.priority })),
  };
}
export const scanAiSettings = async (a: { path?: string; limit?: number }) => (await ai(a)).text;

const QUESTIONS = [
  "Who should be able to open this, and does the code stop everyone else before it does anything? Look at what happens after the check: a redirect without exit goes on.",
  "Is a number, name or key from the visitor used to fetch or change a record? Then the code must also check that the record belongs to this visitor.",
  "Is something only for administrators? Then the role must be checked on the server, for the page and for the action behind it.",
  "Does it trust a price, role, status or user name that the browser sends, or a check that only runs in the browser?",
  "Does it change something? Then another website must not be able to trigger it (CSRF).",
  "Can a visitor who is not logged in make it send mail, files or messages to an address they choose, or with content they choose?",
  "Does an AI model get data that this visitor may not see? An instruction to keep it secret does not work: do not give it the data.",
];
export async function reviewAccess(a: { path?: string; limit?: number; all?: boolean }): Promise<string> {
  const root = await rootOf(a.path), r = await findEntrances(root, (f) => !!inTest(f) || /(^|\/)(e2e|cypress|playwright|__mocks__|mocks?)\//i.test(f)), n = r.entrances.length;
  const none = r.entrances.filter((e) => !e.login.length && !e.maybe.length), unsure = r.entrances.filter((e) => !e.login.length && e.maybe.length), open = none.filter((e) => e.open).length;
  const gaps = r.gaps.length ? ["", "Not checked:", ...gapLines(r.gaps)] : [];
  if (!n && !r.ai.length) return [`NOTHING TO CHECK: no web pages or addresses recognized in ${r.files} source files`, `Scanned: ${root}`, ...gaps].join("\n");
  const out = [`REVIEW: ${n} way(s) into the project; no login check seen for ${none.length}${open ? ` (${open} of them are usually open to everyone, such as a login page)` : ""}, unclear for ${unsure.length}`, `Scanned: ${root}`];
  if (r.included) out.push(`Not listed: ${r.included} PHP file(s) that other files include`);
  const limit = a.limit ?? 40, rows = a.all ? r.entrances : [...none, ...unsure, ...r.entrances.filter((e) => e.login.length && (e.ids.length || e.changes))];
  rows.sort((x, y) => weight(y) - weight(x));
  if (rows.length) out.push("", "Read these first, from the top:", "", ...table(["", "Way in", "Place", "Login check", "Role check", "Changes something", "Chosen by the visitor"], rows.slice(0, limit).map((e) => [
    e.login.length ? "⚪" : e.open ? "🔵" : e.maybe.length ? "🟡" : e.changes || e.ids.length ? "🟠" : "🟡",
    cell(e.what, 90), cell(`${e.file}:${e.line}`), e.login.length ? `seen: ${cell([...e.login, ...e.maybe].slice(0, 4).join(", "), 120)}` : e.maybe.length ? `unclear: ${cell(e.maybe.join(", "), 120)}` : e.open ? "none seen, usually open" : "**none seen**",
    e.role ? "seen" : "–", e.changes ? (e.csrf ? "yes, with CSRF check" : "yes") : "–", cell(e.ids.join(", "), 60) || "–",
  ])));
  if (rows.length > limit) out.push("", `${rows.length - limit} more; raise "limit" to see them.`);
  if (!a.all && rows.length < n) out.push("", `${n - rows.length} more have a login check and only show something; ask for them with "all".`);
  if (r.ai.length) out.push("", "Places that ask an AI model:", ...r.ai.slice(0, 20).map((x) => `  - ${cell(`${x.file}:${x.line}`)}`));
  if (r.notes.length) out.push("", "Keep in mind:", ...r.notes.map((x) => `  - ${cell(x, 300)}`));
  out.push("", "This list is not a verdict. A check that was seen can still be wrong, and a page without one can be meant for everyone. Read the code of each place, starting at the top, and answer:", ...QUESTIONS.map((q, i) => `${i + 1}. ${q}`), "", "Then tell the user in plain words which places are really wrong, which are fine and why, and which were not read.", ...gaps);
  return out.join("\n");
}

export async function image(a: { image?: string; path?: string; limit?: number }, remember = true): Promise<Outcome> {
  if (!a.image) {
    const images = await localImages();
    return { text: [`NOT CHECKED: say which image to scan`, images.length ? "On this machine:" : "There are no images on this machine. Build or pull one first.", ...images.slice(0, 40).map((i) => `  - ${i}`)].join("\n"), todos: [], accepted: [], gaps: [] };
  }
  const warnings: string[] = [];
  const root = await rootOf(a.path);
  const [r, accepted] = await Promise.all([scanImageContents(a.image, warnings), AcceptedRisks.load(root)]);
  if (typeof r === "string") return { text: `NOT CHECKED: ${r}`, todos: [], accepted: [], gaps: [{ file: "Docker image", reason: r }] };
  warnings.push(...accepted.warnings);
  const spot = (p: { name: string }, i: { id: string }) => `${p.name}|${i.id}`;
  const since = await sinceLast(`image:${a.image}`, root, r.packages.flatMap((p) => p.issues.map((i) => spot(p, i))), remember);
  const declared = (await collectDeps(root).catch(() => undefined))?.declared ?? [];
  for (const p of r.packages) p.issues = p.issues.map((i) => (p.bundled && i.priority !== "now" ? { ...i, priority: "review" as const, reason: "found without its own location, usually code bundled inside pip; update pip" } : i)).filter((i) => i.priority === "now" || !accepted.covers([i.id], p.name, `${p.name} ${i.id}`));
  const open = r.packages.filter((p) => p.issues.length);
  const fixable = open.filter((p) => p.issues.some((i) => i.fixed));
  const count = open.reduce((n, p) => n + p.issues.length, 0);
  const besides = accepted.used.length ? ` (besides ${accepted.used.length} accepted)` : "";
  const facts = [r.os && `system ${r.os}${r.eos ? ", which no longer gets security updates" : ""}`, r.created && `built ${r.created}`].filter(Boolean).join("; ");
  const out = [count ? `VULNERABLE: ${count} issue(s) in ${open.length} packages of image ${a.image}, ${fixable.length} package(s) have a fix${besides}` : r.eos ? `END OF LIFE: image ${a.image} has no known vulnerabilities${besides}, but its system no longer gets updates` : `CLEAN: no known vulnerabilities in image ${a.image}${besides}`];
  if (facts) out.push(`Image: ${facts}`);
  if (since.line) out.push(since.line);
  if (r.os?.startsWith("alpine")) out.push("Alpine only publishes vulnerabilities that already have a fix, so unfixed ones are not visible here.");
  const limit = a.limit ?? 25;
  const list = [...fixable, ...open.filter((p) => !fixable.includes(p))];
  const fixes = (p: (typeof open)[number]) => [...new Set(p.issues.map((i) => i.fixed).filter(Boolean))].slice(0, 3).join(", ");
  if (list.length) out.push("", ...table(["Urgency", "Package", "Kind", "Issues", "Worst", "Fixed in"], list.slice(0, limit).map((p) => [
    urgency(p.issues[0]!.priority), `${mark(p.issues.some((i) => since.isNew(spot(p, i))))}${cell(p.name)} ${cell(p.version)}`, p.kind, String(p.issues.length), `${cell(p.issues[0]!.id)}: ${cell(p.issues[0]!.reason, 90)}`, cell(fixes(p)) || "no fix yet"])));
  if (list.length > limit) out.push("", `${list.length - limit} more; raise "limit" to see them.`);
  if (count) out.push("", "System packages are usually fixed by pulling a newer base image and rebuilding; app packages by upgrading them in the project and rebuilding.");
  if (accepted.used.length) out.push("", "Accepted risks:", ...accepted.used.map((u) => `  - ${u}`));
  if (warnings.length) out.push("", "Warnings:", ...[...new Set(warnings)].map((w) => `  - ${w}`));
  const system = fixable.filter((p) => p.kind === "system"), apps = fixable.filter((p) => p.kind === "app");
  const rank = (l: typeof open) => l.map((p) => p.issues[0]!.priority).sort((x, y) => PRIORITIES.indexOf(x) - PRIORITIES.indexOf(y))[0]!;
  const todos: Todo[] = apps.map((p) => {
    // A fix can name one version per release line: take the lowest one above the installed version, then the highest of those.
    const target = p.issues.flatMap((i) => (i.fixed ?? "").split(/,\s*/).filter((v) => v && compareVersions(v, p.version) > 0).sort(compareVersions).slice(0, 1)).sort(compareVersions).at(-1);
    const limit = p.from === "Python" && target ? declared.find((d) => pyName(d.name) === pyName(p.name) && pepSatisfies(target, d.spec) === false) : undefined;
    return {
      about: `${p.from === "Python" ? "PyPI" : p.from === "Node.js" ? "npm" : p.from}|${p.name.toLowerCase()}|${p.version}`, priority: p.issues[0]!.priority, what: `${cell(p.name)} ${cell(p.version)} in the image`,
      why: `${p.issues.length} issue(s); ${cell(p.issues[0]!.reason, 110)}`, fix: p.bundled ? "Update pip in the image" : `→ ${cell(target ?? "see scan_image")}, then rebuild`,
      safe: limit ? `⚠️ Your own limit: ${cell(`${limit.file} only allows ${limit.name}${limit.spec}`)}` : p.bundled ? "–" : "❔ Not checked",
    };
  });
  if (system.length) todos.push({ priority: rank(system), what: `${system.length} system package(s) in the image`, why: `Worst: ${cell(system[0]!.name)}, ${cell(system[0]!.issues[0]!.reason, 80)}`, fix: "Rebuild on the newest base image", safe: "❔ Test the new image" });
  if (r.eos) todos.push({ priority: "planned", what: `${cell(r.os)} in the image`, why: "The system no longer gets security updates", fix: "Move to a newer base image", safe: "❔ Test the new image" });
  const waiting = open.filter((p) => !fixable.includes(p));
  const exploited = waiting.filter((p) => p.issues[0]!.priority === "now");
  for (const p of exploited) todos.push({ priority: "now", what: `${cell(p.name)} ${cell(p.version)} in the image`, why: cell(p.issues[0]!.reason), fix: "No fix yet: remove the package or limit access", safe: "–" });
  const notes = waiting.length ? [`Docker image: ${waiting.reduce((n, p) => n + p.issues.length, 0)} issue(s) in ${waiting.length} packages have no fix yet. Rebuild regularly to pick fixes up.`] : [];
  return { text: out.join("\n"), ...(since.change ? { since: since.change } : {}), todos, accepted: accepted.used, gaps: [], notes, warnings };
}
export const scanImage = async (a: Parameters<typeof image>[0]) => (await image(a)).text;

export const PARTS = ["dependencies", "secrets", "runtimes", "code", "config", "ai", "image"] as const;
export type Part = (typeof PARTS)[number];
export interface FullArgs { path?: string; image?: string; history?: boolean; /** Leave out the other checks. */ only?: Part[]; /** Secrets and own code, in changed files only. */ changed?: boolean; base?: string }
export interface Everything { root: string; overview: string; status: string; urgent: number; results: { name: string; o: Outcome; failed: boolean }[]; todos: Todo[]; open: string[] }

export async function everything(a: FullArgs, detail: boolean, remember = !detail): Promise<Everything> {
  const root = await rootOf(a.path);
  const more = detail ? { limit: 200 } : {};
  const change = changeOf(a) ? { changed: true, ...(a.base ? { base: a.base } : {}) } : undefined;
  const all: [Part, string, () => Promise<Outcome>][] = [
    ["dependencies", "Dependencies", () => dependencies({ path: root, ...more, ...(detail ? { detail: "full" as const } : {}) }, remember)],
    ["secrets", "Secrets", () => secrets({ path: root, ...(change ?? { history: a.history ?? "auto" }), ...more }, remember)],
    ["runtimes", "Outdated software", () => runtimes({ path: root }, remember)], ["code", "Your own code", () => code({ path: root, ...change, ...more }, remember)], ["config", "Configuration", () => config({ path: root, ...more }, remember)],
    ["ai", "AI settings", () => ai({ path: root, ...more }, remember)],
    ["image", "Docker image", () => image({ path: root, image: a.image, ...more }, remember)],
  ];
  const wanted = a.only ?? (change ? ["secrets", "code"] : PARTS.filter((p) => p !== "image" || a.image));
  const parts = all.filter(([key]) => wanted.includes(key));
  let done = 0;
  const settled = await Promise.allSettled(parts.map(([, name, start]) => start().finally(() => report(`${++done} of ${parts.length} checks done: ${name.toLowerCase()}`))));
  const results = settled.map((r, i): { name: string; o: Outcome; failed: boolean } => ({
    name: parts[i]![1], failed: r.status === "rejected",
    o: r.status === "fulfilled" ? r.value : { text: `CHECK FAILED, no conclusion possible: ${(r.reason as Error).message}`, todos: [], accepted: [], gaps: [] },
  }));
  const first = (o: Outcome) => o.text.split("\n", 1)[0]!;
  const inProject = new Set(results.find((r) => r.name === "Dependencies")?.o.todos.map((t) => t.about));
  const todos = sortTodos(results.flatMap((r) => r.o.todos.filter((t) => r.name !== "Docker image" || !t.about || !inProject.has(t.about))));
  const urgent = todos.filter((t) => t.priority === "now" || t.priority === "soon").length;
  const open = results.filter((r) => r.failed || r.o.gaps.length || r.o.warnings?.some((w) => /\bUNKNOWN\b/.test(w)) || /^(NOT CHECKED|INCOMPLETE)/.test(first(r.o)));
  const missing = open.length ? `; ${open.map((r) => r.name.toLowerCase()).join(", ")} not fully checked` : "";
  const accepted = results.flatMap((r) => r.o.accepted);
  const status = urgent ? `ACTION NEEDED: ${urgent} urgent of ${todos.length} item(s)${missing}` : todos.length ? `ISSUES FOUND: ${todos.length} item(s), none urgent${missing}` : open.length ? `INCOMPLETE: nothing found${missing}` : (() => {
    const idle = results.filter((r) => first(r.o).startsWith("NOTHING TO CHECK")).map((r) => r.name.toLowerCase());
    if (idle.length === results.length) return "NOTHING TO CHECK: this folder holds nothing repoguard can check";
    const passed = results.filter((r) => !idle.includes(r.name.toLowerCase())).map((r) => r.name.toLowerCase());
    return idle.length || a.only || change ? `ALL CLEAR for ${passed.join(", ")}${change ? " in changed files" : ""}${idle.length ? `; nothing to check for ${idle.join(", ")}` : ""}` : "ALL CLEAR: every check passed";
  })();
  const out = [
    status, "", `**${cell(basename(root))}**, ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC, repoguard ${VERSION}`, "",
    ...table(["", "Check", "Result"], results.map(({ name, o }) => { const text = first(o); return [text.startsWith("NOTHING TO CHECK") ? "➖" : badge(o.text).split(" ")[0]!, name, cell(text, 260)]; })),
  ];
  const changes = results.filter((r) => r.o.since);
  if (changes.length) out.push("", "**Since the last scan**", "", ...changes.map((r) => `- ${r.name}: ${r.o.since}`));
  if (todos.length) out.push("", "**To do, most urgent first**", "", ...todoTable(todos, detail ? 200 : 15), ...(wanted.includes("dependencies") ? ["", COMPAT_NOTE] : []));
  if (accepted.length) out.push("", `**Accepted risks (${accepted.length})**`, "", ...accepted.map((x) => `- ${cell(x, 260)}`));
  const warnings = [...new Set(results.flatMap((r) => r.o.warnings ?? []))];
  if (warnings.length) out.push("", "**Warnings**", "", ...warnings.slice(0, 12).map((w) => `- ${cell(w, 400)}`));
  const notes = results.flatMap((r) => r.o.notes ?? []);
  if (notes.length) out.push("", "**Good to know**", "", ...notes.map((n) => `- ${cell(n, 300)}`));
  const gaps = results.flatMap((r) => r.o.gaps);
  if (gaps.length) out.push("", "**Not checked**", "", ...gapLines(gaps, 10).map((l) => `- ${cell(l.replace(/^\s*- /, ""), 400)}`));
  return { root, overview: out.join("\n"), status, urgent, results, todos, open: open.map((r) => r.name) };
}

export const fullCheck = async (a: FullArgs) => `${(await withSharedListings(() => everything(a, false))).overview}\n\nFor details, run the separate scan of that part.`;

export async function acceptRisk(a: { path?: string; id: string; where?: string; reason: string; until: string }): Promise<string> {
  const root = await rootOf(a.path);
  const path = await addAccepted(root, { id: a.id, ...(a.where ? { where: a.where } : {}), reason: a.reason, until: a.until });
  return `ACCEPTED: ${a.id}${a.where ? ` for ${a.where}` : ""} until ${a.until}\nSaved in ${path}. It stays listed under accepted risks and counts again after that date. Something known to be exploited is always shown.`;
}

const REPORT = "repoguard-report.md";
const REPORT_MARK = "<!-- Created by repoguard. It is replaced on the next run. -->";

export async function saveReport(a: FullArgs): Promise<string> {
  const root = await rootOf(a.path);
  const target = join(root, REPORT);
  const existing = await lstat(target).catch(() => undefined);
  if (existing && (!existing.isFile() || !(await readFile(target, "utf8")).startsWith(REPORT_MARK))) throw new Error(`${target} exists and was not created by repoguard, so it was left alone`);
  const { overview, results } = await withSharedListings(() => everything({ ...a, path: root }, true));
  // Details quote third-party text, so they go in code blocks whose fence is longer than any run of backticks inside.
  const block = (text: string) => { const fence = "`".repeat(Math.max(3, ...[...text.matchAll(/`+/g)].map((m) => m[0].length + 1))); return `${fence}text\n${text}\n${fence}`; };
  await writeFile(target, [REPORT_MARK, "# Security report", "", badge(overview), "", "# Details", ...results.flatMap((r) => ["", `## ${r.name}`, "", block(badge(r.o.text))]), ""].join("\n"));
  return `REPORT SAVED: ${target}\n${badge(overview.split("\n", 1)[0]!)}\nThe report lists weaknesses in this project. Do not commit it to a public repository.`;
}
