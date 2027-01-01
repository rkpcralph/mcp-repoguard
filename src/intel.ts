import { NotFound, cacheGet, cacheSet, getJson, mapLimit } from "./http.ts";
import type { Dep, Gap } from "./lockfiles.ts";
import { pepSatisfies } from "./ranges.ts";
import { NATIVE, asNative, repoOf } from "./clibs.ts";
import { NEEDS_SECOND, ONLY_SECOND, secondOpinion } from "./second.ts";
import { compareVersions, isPrerelease } from "./versions.ts";

const OSV = "https://api.osv.dev/v1";
const KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS = "https://api.first.org/data/v1/epss";
const HOUR = 3_600_000;

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";
export type Priority = "now" | "soon" | "planned" | "review" | "routine";
export const PRIORITIES: Priority[] = ["now", "soon", "planned", "review", "routine"];
export interface KevEntry { dateAdded: string; dueDate: string; ransomware: boolean; action: string }
export interface Finding {
  id: string; cves: string[]; summary: string; severity: Severity; malicious: boolean; fixed?: string; /** Lowest fix within the installed release line. */ fixedNear?: string;
  score?: number; vector?: string; published?: string; references: string[]; epss?: number; kev?: KevEntry; priority: Priority; reason: string;
}
export type PackageRef = Pick<Dep, "ecosystem" | "name" | "version">;
const keyOf = (p: PackageRef) => `${p.ecosystem}|${p.name}|${p.version}`;

/** CVSS 3.x base score, per the FIRST specification. */
export function cvss3(vector: string): number | undefined {
  if (!vector.startsWith("CVSS:3")) return undefined;
  const m = Object.fromEntries(vector.split("/").slice(1).map((p) => p.split(":")));
  const scope = m.S === "C";
  const cia: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
  const w = [
    { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV as string], { L: 0.77, H: 0.44 }[m.AC as string],
    { N: 0.85, L: scope ? 0.68 : 0.62, H: scope ? 0.5 : 0.27 }[m.PR as string], { N: 0.85, R: 0.62 }[m.UI as string],
    cia[m.C!], cia[m.I!], cia[m.A!],
  ];
  if (w.some((x) => x === undefined)) return undefined;
  const [av, ac, pr, ui, c, i, a] = w as [number, number, number, number, number, number, number];
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const raw = Math.min((scope ? 1.08 : 1) * (impact + 8.22 * av * ac * pr * ui), 10);
  const n = Math.round(raw * 100_000);
  return n % 10_000 === 0 ? n / 100_000 : (Math.floor(n / 10_000) + 1) / 10;
}

const fromScore = (s: number): Severity => (s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : "low");
const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

export function severityOf(record: any): Severity {
  const label = String(record.database_specific?.severity ?? "").toLowerCase();
  const named = ({ critical: "critical", high: "high", moderate: "medium", medium: "medium", low: "low" } as Record<string, Severity>)[label];
  if (named) return named;
  const scores = (record.severity ?? []).map((s: any) => cvss3(String(s.score))).filter((s: any) => s !== undefined);
  return scores.length ? fromScore(Math.max(...scores)) : "unknown";
}

function bestVector(records: any[]): { score?: number; vector?: string } {
  const vectors: string[] = records.flatMap((r) => (r.severity ?? []).map((s: any) => String(s.score)));
  const scored = vectors.map((vector) => ({ vector, score: cvss3(vector) })).filter((v) => v.score !== undefined).sort((a, b) => b.score! - a.score!)[0];
  return scored ?? (vectors[0] ? { vector: vectors[0] } : {});
}

const normal = (eco: string, name: string) => (eco === "PyPI" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name);

/** Versions in the same line should not contain breaking changes. Below 1.0, npm and Cargo treat every minor version as breaking. */
export function releaseLine(ecosystem: string, version: string): string {
  const [major, minor] = version.replace(/^v/, "").split(".");
  return major === "0" && ["npm", "crates.io", "Pub", "Hex"].includes(ecosystem) ? `0.${minor}` : major!;
}

/** The lowest fixed version above the installed one, for this package only. */
export function fixedVersion(record: any, pkg: PackageRef, sameLine = false): string | undefined {
  const fixes: string[] = [];
  for (const a of record.affected ?? []) {
    if (String(a.package?.ecosystem).split(":")[0] !== pkg.ecosystem || normal(pkg.ecosystem, a.package.name) !== normal(pkg.ecosystem, pkg.name)) continue;
    for (const r of a.ranges ?? []) {
      if (r.type === "GIT") continue;
      let introduced = "0";
      for (const e of r.events ?? []) {
        if (e.introduced !== undefined) introduced = e.introduced;
        if (e.fixed && (introduced === "0" || compareVersions(pkg.version, introduced) >= 0) && compareVersions(e.fixed, pkg.version) > 0) fixes.push(e.fixed);
      }
    }
  }
  const line = releaseLine(pkg.ecosystem, pkg.version);
  return fixes.filter((v) => !sameLine || releaseLine(pkg.ecosystem, v) === line).sort(compareVersions)[0];
}

export async function osvIds(pkgs: PackageRef[]): Promise<Map<string, { id: string; modified: string }[]>> {
  const out = new Map<string, { id: string; modified: string }[]>(pkgs.map((p) => [keyOf(p), []]));
  let pending = pkgs.filter((p) => !ONLY_SECOND.has(p.ecosystem) && (!NATIVE.has(p.ecosystem) || repoOf(p.ecosystem, p.name))).map((p) => ({ p, token: undefined as string | undefined }));
  for (let round = 0; pending.length; round++) {
    if (round > 50) throw new Error("api.osv.dev: too many result pages");
    const next: typeof pending = [];
    const chunks = [];
    for (let i = 0; i < pending.length; i += 500) chunks.push(pending.slice(i, i + 500));
    await mapLimit(chunks, 3, async (chunk) => {
      const res = await getJson(`${OSV}/querybatch`, {
        queries: chunk.map(({ p, token }) => ({ package: NATIVE.has(p.ecosystem) ? { ecosystem: "GIT", name: repoOf(p.ecosystem, p.name) } : { ecosystem: p.ecosystem, name: p.name }, version: p.version, ...(token ? { page_token: token } : {}) })),
      });
      if (res.results?.length !== chunk.length) throw new Error("api.osv.dev: incomplete batch response");
      chunk.forEach(({ p }, i) => {
        out.get(keyOf(p))!.push(...(res.results[i]?.vulns ?? []));
        if (res.results[i]?.next_page_token) next.push({ p, token: res.results[i].next_page_token });
      });
    });
    pending = next;
  }
  return out;
}

export async function osvRecord(id: string, modified?: string): Promise<any> {
  const key = `osv:${id}`;
  const hit = await cacheGet<any>(key);
  if (hit && (modified ? hit.value.modified === modified : hit.ageMs < 6 * HOUR)) return hit.value;
  const record = await getJson(`${OSV}/vulns/${encodeURIComponent(id)}`);
  await cacheSet(key, record);
  return record;
}

export async function kevCatalog(warnings: string[]): Promise<Map<string, KevEntry> | undefined> {
  const hit = await cacheGet<[string, KevEntry][]>("kev");
  if (hit && hit.ageMs < 6 * HOUR) return new Map(hit.value);
  try {
    const data = await getJson(KEV);
    if (!Array.isArray(data.vulnerabilities) || !data.vulnerabilities.length) throw new Error("www.cisa.gov: empty catalog");
    const entries: [string, KevEntry][] = data.vulnerabilities.map((v: any) => [v.cveID, {
      dateAdded: v.dateAdded, dueDate: v.dueDate, ransomware: v.knownRansomwareCampaignUse === "Known", action: v.requiredAction,
    }]);
    await cacheSet("kev", entries);
    return new Map(entries);
  } catch (e) {
    warnings.push(hit
      ? `CISA KEV refresh failed (${(e as Error).message}); using a copy that is ${Math.round(hit.ageMs / HOUR)}h old`
      : `CISA KEV unavailable (${(e as Error).message}); known-exploited status is UNKNOWN`);
    return hit && new Map(hit.value);
  }
}

export async function epssScores(cves: string[], warnings: string[]): Promise<Map<string, number>> {
  const out = new Map<string, number>();
  const missing: string[] = [];
  await mapLimit(cves, 16, async (cve) => {
    const hit = await cacheGet<number>(`epss:${cve}`);
    if (hit && hit.ageMs < 12 * HOUR) out.set(cve, hit.value);
    else missing.push(cve);
  });
  const chunks = [];
  for (let i = 0; i < missing.length; i += 80) chunks.push(missing.slice(i, i + 80));
  await mapLimit(chunks, 3, async (chunk) => {
    try {
      const res = await getJson(`${EPSS}?limit=100&cve=${chunk.join(",")}`);
      for (const row of res.data ?? []) {
        out.set(row.cve, Number(row.epss));
        await cacheSet(`epss:${row.cve}`, Number(row.epss));
      }
    } catch (e) {
      warnings.push(`EPSS unavailable for ${chunk.length} CVE(s) (${(e as Error).message}); exploit probability is UNKNOWN`);
    }
  });
  return out;
}

export function prioritise(f: Pick<Finding, "malicious" | "kev" | "epss" | "severity">): { priority: Priority; reason: string } {
  if (f.malicious) return { priority: "now", reason: "reported as a malicious package" };
  if (f.kev) return { priority: "now", reason: `known exploited (CISA KEV${f.kev.ransomware ? ", used by ransomware" : ""})` };
  if (f.epss !== undefined && f.epss >= 0.1) return { priority: "soon", reason: `EPSS ${(f.epss * 100).toFixed(0)}% chance of exploitation within 30 days` };
  if (f.severity === "critical") return { priority: "soon", reason: "critical severity" };
  if (f.severity === "high") return { priority: "planned", reason: "high severity, no sign of exploitation" };
  if (f.severity === "unknown") return { priority: "review", reason: "no severity published, judge by hand" };
  return { priority: "routine", reason: `${f.severity} severity` };
}

/** Merge records that describe the same flaw (GHSA, PYSEC, GO, ... linked through aliases). */
function groupByAlias(records: any[]): any[][] {
  const groups: { ids: Set<string>; records: any[] }[] = [];
  for (const r of records) {
    const ids = new Set<string>([r.id, ...(r.aliases ?? [])]);
    const hits = groups.filter((g) => [...ids].some((i) => g.ids.has(i)));
    const merged = { ids: new Set([...ids, ...hits.flatMap((g) => [...g.ids])]), records: [...hits.flatMap((g) => g.records), r] };
    for (const h of hits) groups.splice(groups.indexOf(h), 1);
    groups.push(merged);
  }
  return groups.map((g) => g.records);
}

export interface Upgrade { version: string; remaining?: number }
export interface PackageResult extends PackageRef { findings: Finding[]; upgrade?: Upgrade; /** A smaller step within the same release line, when the full fix leaves it. */ smaller?: Upgrade }

/** Everything both databases know about these packages. `reasons` receives why the second one could not be asked. */
async function issuesOf(pkgs: PackageRef[], warnings: string[], reasons: Set<string>): Promise<Map<string, any[]>> {
  const ids = await osvIds(pkgs);
  const records = new Map<string, any>();
  await mapLimit([...new Map([...ids.values()].flat().map((v) => [v.id, v.modified] as const))], 12, async ([id, modified]) => {
    try {
      records.set(id, await osvRecord(id, modified));
    } catch (e) {
      warnings.push(`Details for ${id} unavailable (${(e as Error).message})`);
      records.set(id, { id, summary: "details unavailable" });
    }
  });
  const out = new Map(pkgs.map((p) => [keyOf(p), ids.get(keyOf(p))!.map((v) => records.get(v.id)).filter((r) => !r.withdrawn).map((r) => (NATIVE.has(p.ecosystem) ? asNative(r, p) : r))]));
  const more = await secondOpinion(pkgs, (i) => new Set(out.get(keyOf(pkgs[i]!))!.flatMap((r) => [r.id, ...(r.aliases ?? [])]))).catch((e: Error) => e.message);
  if (typeof more === "string") reasons.add(more);
  else pkgs.forEach((p, i) => { out.get(keyOf(p))!.push(...more[i]!); });
  return out;
}

/** Throws when OSV cannot answer: a failed lookup must never look like a clean result. */
export async function checkPackages(pkgs: PackageRef[], warnings: string[], gaps: Gap[] = []): Promise<Map<string, PackageResult>> {
  const reasons = new Set<string>();
  const found = await issuesOf(pkgs, warnings, reasons);
  if (reasons.size) {
    const thin = [...new Set(pkgs.map((p) => p.ecosystem).filter((e) => NEEDS_SECOND.has(e)))];
    const text = `the second vulnerability database could not be used (${[...reasons][0]})`;
    if (thin.length) gaps.push({ file: `${thin.join(" and ")} packages`, reason: `${text}; the first one misses ${thin.every((e) => ONLY_SECOND.has(e)) ? "all" : "some"} advisories for these` });
    warnings.push(`${text[0]!.toUpperCase()}${text.slice(1)}, so only OSV was asked`);
  }
  const hit = pkgs.filter((p) => found.get(keyOf(p))!.length);
  const records = [...found.values()].flat();
  const cves = [...new Set(records.flatMap((r) => [r.id, ...(r.aliases ?? [])]).filter((i) => i.startsWith("CVE-")))];
  const [kev, epss] = cves.length ? await Promise.all([kevCatalog(warnings), epssScores(cves, warnings)]) : [undefined, new Map<string, number>()];

  const out = new Map<string, PackageResult>();
  for (const p of hit) {
    const findings = groupByAlias(found.get(keyOf(p))!).map((group): Finding => {
      const all = [...new Set(group.flatMap((r) => [r.id, ...(r.aliases ?? [])]))] as string[];
      const found = all.filter((i) => i.startsWith("CVE-")).sort();
      const scores = found.map((c) => epss.get(c)).filter((s) => s !== undefined);
      const base = {
        id: all.find((i) => i.startsWith("MAL-")) ?? all.find((i) => i.startsWith("GHSA-")) ?? all[0]!,
        cves: found,
        summary: String(group.find((r) => r.summary)?.summary ?? group.find((r) => r.details)?.details ?? "").replace(/\s+/g, " ").slice(0, 160),
        severity: group.map(severityOf).sort((a, b) => RANK[b] - RANK[a])[0]!,
        malicious: all.some((i) => i.startsWith("MAL-")),
        ...bestVector(group),
        published: group.map((r) => r.published).filter(Boolean).sort()[0]?.slice(0, 10),
        references: [...new Set<string>(group.flatMap((r) => (r.references ?? []).map((x: any) => String(x.url))))].slice(0, 4),
        // Records of the same flaw can disagree; the highest version satisfies them all.
        fixed: group.map((r) => fixedVersion(r, p)).filter((v) => v !== undefined).sort(compareVersions).at(-1),
        fixedNear: group.map((r) => fixedVersion(r, p, true)).filter((v) => v !== undefined).sort(compareVersions).at(-1),
        epss: scores.length ? Math.max(...scores) : undefined,
        kev: found.map((c) => kev?.get(c)).find(Boolean),
      };
      return { ...base, ...prioritise(base) };
    });
    findings.sort((a, b) => PRIORITIES.indexOf(a.priority) - PRIORITIES.indexOf(b.priority) || (b.epss ?? 0) - (a.epss ?? 0));
    if (findings.length) out.set(keyOf(p), { ecosystem: p.ecosystem, name: p.name, version: p.version, findings });
  }

  // Suggest one upgrade per package. Ask OSV about that version too, and move further up while it has issues of its own.
  const highestFix = (fixes: (string | undefined)[]) => {
    const known = fixes.filter((v) => v !== undefined);
    const stable = known.filter((v) => !isPrerelease(v));
    return (stable.length ? stable : known).sort(compareVersions).at(-1);
  };
  const settle = async (field: "upgrade" | "smaller", start: { r: PackageResult; version: string }[]) => {
    let open = start;
    try {
      for (let round = 0; open.length && round < 5; round++) {
        const refs = open.map(({ r, version }) => ({ ecosystem: r.ecosystem, name: r.name, version }));
        const left = await issuesOf(refs, warnings, reasons);
        const next = await mapLimit(refs.map((ref, i) => ({ ref, r: open[i]!.r })), 4, async ({ ref, r }) => {
          const issues = left.get(keyOf(ref))!;
          r[field] = { version: ref.version, remaining: groupByAlias(issues).length };
          if (!issues.length) return undefined;
          const version = highestFix(issues.map((rec) => fixedVersion(rec, ref, field === "smaller")));
          return version && { r, version };
        });
        open = next.filter((n): n is { r: PackageResult; version: string } => !!n);
      }
    } catch (e) {
      warnings.push(`Upgrade suggestions could not be fully verified (${(e as Error).message})`);
      for (const { r, version } of open) r[field] ??= { version };
    }
  };
  const targets = (pick: (f: Finding) => string | undefined, from: PackageResult[]) => from.flatMap((r) => {
    const version = r.findings.some((f) => f.malicious) ? undefined : highestFix(r.findings.map(pick));
    return version ? [{ r, version }] : [];
  });
  await settle("upgrade", targets((f) => f.fixed, [...out.values()]));
  await settle("smaller", targets((f) => f.fixedNear, [...out.values()].filter((r) => r.upgrade && releaseLine(r.ecosystem, r.upgrade.version) !== releaseLine(r.ecosystem, r.version))));
  return out;
}

export const resultKey = keyOf;

export interface RegistryInfo { latest: string; version?: string; published?: string; firstPublished?: string; notes: string[] }

const DEPS_DEV: Record<string, string> = { Go: "GO", "crates.io": "CARGO", RubyGems: "RUBYGEMS", Maven: "MAVEN", NuGet: "NUGET" };
/** The registries that can say whether a name exists. */
export async function listedVersions(ecosystem: string, name: string): Promise<{ version: string; at?: string; note?: string }[]> {
  if (DEPS_DEV[ecosystem]) {
    const d = await getJson(`https://api.deps.dev/v3/systems/${DEPS_DEV[ecosystem]}/packages/${encodeURIComponent(name)}`);
    return (d.versions ?? []).map((v: any) => ({ version: String(v.versionKey.version).replace(/^v/, ""), at: v.publishedAt, ...(v.isDeprecated ? { note: `deprecated: ${String(v.deprecatedReason || "no reason given").slice(0, 200)}` } : {}) }));
  }
  if (ecosystem === "Packagist") {
    if (!/^[\w.-]+\/[\w.-]+$/.test(name)) throw new NotFound("not a valid Packagist name");
    const d = await getJson(`https://repo.packagist.org/p2/${name.toLowerCase()}.json`);
    // Only the first entry is complete; later ones repeat what changed.
    const all: any[] = d.packages?.[name.toLowerCase()] ?? [];
    const gone = all[0]?.abandoned;
    return all.map((v) => ({ version: String(v.version).replace(/^v/, ""), at: v.time, ...(gone ? { note: `abandoned${typeof gone === "string" ? `, use ${gone.slice(0, 80)} instead` : ""}` } : {}) }));
  }
  if (ecosystem === "npm") {
    const d = await getJson(`https://registry.npmjs.org/${encodeURIComponent(name).replace("%40", "@")}`);
    return Object.entries<any>(d.versions ?? {}).map(([version, v]) => ({ version, at: d.time?.[version], ...(v?.deprecated ? { note: `deprecated: ${String(v.deprecated).slice(0, 200)}` } : {}) }));
  }
  if (ecosystem === "PyPI") {
    const d = await getJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
    return Object.entries<any[]>(d.releases ?? {}).filter(([, files]) => files.length).map(([version, files]) => ({ version, at: files[0].upload_time_iso_8601, ...(files.every((f) => f.yanked) ? { note: `withdrawn: ${String(files[0].yanked_reason ?? "no reason given").slice(0, 200)}` } : {}) }));
  }
  if (ecosystem === "Pub") return ((await getJson(`https://pub.dev/api/packages/${encodeURIComponent(name)}`)).versions ?? []).map((v: any) => ({ version: v.version, at: v.published, ...(v.retracted ? { note: "retracted by its author" } : {}) }));
  if (ecosystem === "Hex") return ((await getJson(`https://hex.pm/api/packages/${encodeURIComponent(name)}`)).releases ?? []).map((v: any) => ({ version: v.version, at: v.inserted_at }));
  throw new Error(`no registry known for ${ecosystem}`);
}

/** undefined = the package does not exist. */
export async function registryInfo(ecosystem: string, name: string, version?: string): Promise<RegistryInfo | undefined> {
  try {
    if (ecosystem !== "npm" && ecosystem !== "PyPI") {
      const all = await listedVersions(ecosystem, name);
      const sorted = [...all].sort((a, b) => compareVersions(a.version, b.version));
      const latest = (sorted.findLast((v) => !isPrerelease(v.version)) ?? sorted.at(-1))?.version;
      if (!latest) return undefined;
      const wanted = version ?? latest;
      const v = all.find((x) => x.version === wanted) ?? all.find((x) => compareVersions(x.version, wanted) === 0 && isPrerelease(x.version) === isPrerelease(wanted));
      return { latest, version: v?.version, published: v?.at, firstPublished: all.map((x) => x.at).filter((x) => x !== undefined).sort()[0], notes: v?.note ? [v.note] : [] };
    }
    if (ecosystem === "npm") {
      const d = await getJson(`https://registry.npmjs.org/${encodeURIComponent(name).replace("%40", "@")}`);
      const latest = d["dist-tags"]?.latest;
      const v = d.versions?.[version ?? latest];
      const notes: string[] = [];
      if (v?.deprecated) notes.push(`deprecated: ${String(v.deprecated).slice(0, 200)}`);
      if (v?.hasInstallScript || v?.scripts?.preinstall || v?.scripts?.install || v?.scripts?.postinstall) notes.push("runs a script during install");
      return { latest, version: v?.version, published: d.time?.[v?.version], firstPublished: d.time?.created, notes };
    }
    const d = await getJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
    const wanted = version ?? d.info.version;
    const files = d.releases?.[wanted];
    const dates = Object.values<any[]>(d.releases ?? {}).flat().map((f) => f.upload_time_iso_8601).sort();
    const notes = files?.length && files.every((f: any) => f.yanked) ? [`yanked: ${files[0].yanked_reason ?? "no reason given"}`] : [];
    return { latest: d.info.version, version: files ? wanted : undefined, published: files?.[0]?.upload_time_iso_8601, firstPublished: dates[0], notes };
  } catch (e) {
    if (e instanceof NotFound) return undefined;
    throw e;
  }
}

/** The version pip would choose today for this requirement. */
export async function newestAllowed(name: string, spec: string, python?: string): Promise<string | undefined> {
  const { releases } = await getJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
  return Object.entries<any[]>(releases ?? {})
    .filter(([v, files]) => !isPrerelease(v) && pepSatisfies(v, spec) && files.some((f) => !f.yanked && (!python || !f.requires_python || pepSatisfies(python, f.requires_python) !== false)))
    .map(([v]) => v).sort(compareVersions).at(-1);
}

export async function cveRecord(cve: string): Promise<any | undefined> {
  try {
    return await getJson(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(cve)}`);
  } catch (e) {
    if (e instanceof NotFound) return undefined;
    throw e;
  }
}
