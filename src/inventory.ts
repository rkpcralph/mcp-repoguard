import { AcceptedRisks } from "./accepted.ts";
import { NotFound, cacheGet, cacheSet, getJson, mapLimit } from "./http.ts";
import { listedVersions, releaseLine } from "./intel.ts";
import { type Dep, collectDeps } from "./lockfiles.ts";
import { rootOf } from "./tools.ts";
import { compareVersions, isPrerelease } from "./versions.ts";
import { cell, gapLines, table } from "./view.ts";

const where = (d: Dep) => cell(d.origins[0]!.file, 80) + (d.origins.length > 1 ? ` and ${d.origins.length - 1} more` : "");

type Listed = Awaited<ReturnType<typeof listedVersions>>;
async function versionsOf(ecosystem: string, name: string): Promise<Listed> {
  const key = `versions:${ecosystem}:${name}`, hit = await cacheGet<Listed>(key);
  if (hit && hit.ageMs < 6 * 3_600_000) return hit.value;
  const list = await listedVersions(ecosystem, name);
  await cacheSet(key, list);
  return list;
}

export interface Behind { dep: Dep; latest: string; /** Newest version that should not break anything. */ near?: string; step: "major" | "minor" | "patch"; note?: string; published?: string }
/** undefined = nothing newer, and nothing wrong with this version. */
export function behind(dep: Dep, all: Listed): Behind | undefined {
  const usable = all.filter((v) => /^\d/.test(v.version) && !isPrerelease(v.version)), good = usable.filter((v) => !v.note);
  const sorted = (good.length ? good : usable).sort((a, b) => compareVersions(a.version, b.version)), latest = sorted.at(-1);
  const note = all.find((v) => v.version === dep.version)?.note;
  if (!latest || compareVersions(latest.version, dep.version) <= 0) return note ? { dep, latest: dep.version, step: "patch", note } : undefined;
  const line = releaseLine(dep.ecosystem, dep.version), near = sorted.findLast((v) => releaseLine(dep.ecosystem, v.version) === line)?.version;
  const part = (v: string) => v.split(".")[1] ?? "0", major = releaseLine(dep.ecosystem, latest.version) !== line;
  return {
    dep, latest: latest.version, step: major ? "major" : part(latest.version) !== part(dep.version) ? "minor" : "patch",
    ...(near && compareVersions(near, dep.version) > 0 ? { near } : {}), ...(note ? { note } : {}), ...(latest.at ? { published: latest.at.slice(0, 10) } : {}),
  };
}

export async function listOutdated(a: { path?: string; all?: boolean; limit?: number }): Promise<string> {
  const root = await rootOf(a.path), { deps, gaps } = await collectDeps(root);
  // What a package pulls in is updated together with that package.
  const own = deps.filter((d) => a.all || d.origins.some((o) => o.direct !== false));
  if (!own.length) return gaps.length ? ["NOT CHECKED: dependencies exist but none could be resolved", "", "Not checked:", ...gapLines(gaps)].join("\n") : "NOTHING TO CHECK: no dependency files found";
  const warnings: string[] = [];
  const looked = await mapLimit(own, 8, async (d) => {
    try { return behind(d, await versionsOf(d.ecosystem, d.name)); } catch (e) { warnings.push(`${d.name}: ${e instanceof NotFound ? "not in the public registry" : `could not be looked up (${(e as Error).message})`}`); return undefined; }
  });
  const found = looked.filter((b) => b !== undefined), rank = ["major", "minor", "patch"];
  found.sort((x, y) => Number(!!y.note) - Number(!!x.note) || rank.indexOf(x.step) - rank.indexOf(y.step) || x.dep.name.localeCompare(y.dep.name));
  const kind = a.all ? "packages" : "packages this project asks for itself", major = found.filter((b) => b.step === "major").length, dropped = found.filter((b) => b.note).length;
  const besides = warnings.length ? `; ${warnings.length} could not be looked up` : gaps.length ? "; part of the project was not checked" : "";
  const status = found.length ? `OUTDATED: ${found.length} of ${own.length} ${kind} have a newer version or are no longer maintained (${major} major, ${dropped} deprecated)${besides}` : besides ? `INCOMPLETE: nothing outdated in the packages checked${besides}` : `UP TO DATE: all ${own.length} ${kind}`;
  const limit = a.limit ?? 50, out = [status, `Scanned: ${root}`];
  if (found.length) out.push("", ...table(["Package", "Installed", "Safe step", "Newest", "Size", "Remark", "Where"], found.slice(0, limit).map((b) => [
    `${cell(b.dep.name)}${b.dep.dev ? " (dev)" : ""}`, cell(b.dep.version), b.near && b.near !== b.latest ? cell(b.near) : b.step === "major" ? "–" : cell(b.latest), `${cell(b.latest)}${b.published ? ` (${b.published})` : ""}`, b.latest === b.dep.version ? "–" : b.step, cell(b.note ?? "", 120), where(b.dep),
  ])));
  if (found.length > limit) out.push("", `${found.length - limit} more not shown; raise "limit" to see them.`);
  if (found.length) out.push("", "Outdated is not the same as unsafe: scan_dependencies tells which versions have known vulnerabilities. A major step can change behaviour, so read its release notes, and use check_package with this folder to see whether it fits.");
  if (gaps.length) out.push("", "Not checked:", ...gapLines(gaps));
  if (warnings.length) out.push("", "Warnings:", ...warnings.slice(0, 10).map((w) => `  - ${cell(w, 200)}`));
  return out.join("\n");
}

export type LicenseKind = "free" | "library" | "share" | "network" | "restricted" | "unknown";
const KINDS: LicenseKind[] = ["free", "library", "unknown", "share", "network", "restricted"];
const MEANS: Record<LicenseKind, string> = {
  free: "Use it freely; keep the license text", library: "Fine to use; share your changes to the package itself",
  share: "If you give your program to others, you may have to give its source code under this license too", network: "The same, also when people only use your program over the internet",
  restricted: "Not free for every use, for example commercial use: read it first", unknown: "No license that could be recognized. Without one you have no permission to use it: look it up",
};
function one(id: string): LicenseKind {
  const s = id.trim();
  if (/^(AGPL|SSPL|OSL)/i.test(s)) return "network";
  if (/^(BUSL|BSL-1\.1|Elastic|ELv2|CC-BY(-\w+)*-N[CD]|PolyForm|Commons-Clause|UNLICENSED|proprietary|SEE LICEN[CS]E|FSL|Confluent)/i.test(s)) return "restricted";
  if (/^(LGPL|MPL|EPL|CDDL|CPL|MS-RL|APSL|GPL-[\w.+-]+-with-(classpath|gcc|autoconf|bison|font)\S*)/i.test(s)) return "library";
  if (/^(GPL|EUPL|CC-BY-SA|CECILL-2|Sleepycat|ODbL|QPL)/i.test(s)) return "share";
  if (/^(MIT|MIT-0|X11|Apache|BSD|0BSD|ISC|Unlicense|CC0|CC-BY-[234]|WTFPL|Zlib|libpng|Python|PSF|CNRI|BSL-1\.0|BlueOak|Artistic|Unicode|NCSA|PostgreSQL|OFL|AFL|Ruby|curl|HPND|W3C|MS-PL|bzip2|ICU|OpenSSL|TCL|PHP|ZPL|CDLA-Permissive|MulanPSL|FTL|IJG|JSON|UPL|CECILL-B|NTP|SSH|Info-ZIP|Beerware|public domain)/i.test(s)) return "free";
  return "unknown";
}
/** "MIT OR GPL-2.0" leaves the choice to you, "MIT AND GPL-2.0" means both apply. */
export function licenseKind(expression: string): LicenseKind {
  const parts = expression.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const pick = (a: LicenseKind, b: LicenseKind, most: boolean) => ((KINDS.indexOf(a) > KINDS.indexOf(b)) === most ? a : b);
  const atom = (): LicenseKind => {
    if (parts[i] === "(") { i++; const v = either(); if (parts[i] === ")") i++; return v; }
    const name: string[] = [];
    while (i < parts.length && !/^(\(|\)|OR|AND|WITH)$/i.test(parts[i]!)) name.push(parts[i++]!);
    const kind = one(name.join(" "));
    if (!/^WITH$/i.test(parts[i] ?? "")) return kind;
    const extra = parts[i + 1] ?? ""; i += 2;
    return kind === "share" && /classpath|gcc|linking|bison|autoconf|font|LLVM|universal-foss/i.test(extra) ? "library" : kind;
  };
  const both = () => { let v = atom(); while (/^AND$/i.test(parts[i] ?? "")) { i++; v = pick(v, atom(), true); } return v; };
  const either = (): LicenseKind => { let v = both(); while (/^OR$/i.test(parts[i] ?? "")) { i++; const w = both(); v = v === "unknown" ? w : w === "unknown" ? v : pick(v, w, false); } return v; };
  return parts.length ? either() : "unknown";
}

const SYSTEMS: Record<string, string> = { npm: "NPM", PyPI: "PYPI", Go: "GO", "crates.io": "CARGO", RubyGems: "RUBYGEMS", Maven: "MAVEN", NuGet: "NUGET" };
/** What the package itself says. undefined = the source has nothing about this version. */
async function licenseOf(d: Dep): Promise<string | undefined> {
  const key = `license:${d.ecosystem}:${d.name}@${d.version}`, hit = await cacheGet<string>(key);
  if (hit && (hit.value || hit.ageMs < 7 * 86_400_000)) return hit.value;
  let found: string | undefined;
  const list = (v: unknown) => [v].flat().filter((x) => typeof x === "string" && x).map((x) => (/\s(OR|AND)\s/i.test(x as string) ? `(${x})` : (x as string)));
  if (SYSTEMS[d.ecosystem]) {
    const version = d.ecosystem === "Go" && !d.version.startsWith("v") ? `v${d.version}` : d.version;
    found = list((await getJson(`https://api.deps.dev/v3/systems/${SYSTEMS[d.ecosystem]}/packages/${encodeURIComponent(d.name)}/versions/${encodeURIComponent(version)}`)).licenses).join(" AND ");
  } else if (d.ecosystem === "Packagist") {
    if (!/^[\w.-]+\/[\w.-]+$/.test(d.name)) return undefined;
    const id = d.name.toLowerCase();
    // Later entries only hold what changed, so the license can come from an entry before it. In PHP several licenses are a choice.
    let license: unknown;
    for (const v of (await getJson(`https://repo.packagist.org/p2/${id}.json`)).packages?.[id] ?? []) { if (v.license) license = v.license; if (String(v.version).replace(/^v/, "") === d.version) { found = list(license === "__unset" ? [] : license).join(" OR "); break; } }
  } else if (d.ecosystem === "Hex") found = list((await getJson(`https://hex.pm/api/packages/${encodeURIComponent(d.name)}`)).meta?.licenses).join(" AND ");
  else if (d.ecosystem === "Pub") found = ((await getJson(`https://pub.dev/api/packages/${encodeURIComponent(d.name)}/score`)).tags ?? []).flatMap((t: string) => { const m = /^license:(?!fsf-libre|osi-approved|unknown)(.+)$/.exec(t); return m ? [m[1]!.toUpperCase()] : []; }).join(" AND ");
  else if (d.ecosystem === "CRAN") {
    if (!/^[A-Za-z][\w.]*$/.test(d.name)) return undefined;
    // R writes "GPL (>= 2) | MIT + file LICENSE": "|" is a choice, and the file only adds the names of the makers.
    const said = String((await getJson(`https://crandb.r-pkg.org/${d.name}/${encodeURIComponent(d.version)}`)).License ?? "");
    found = said.split("|").map((l) => l.replace(/\+\s*file LICEN[CS]E/i, "").replace(/\([^)]*\)/g, "").replace(/Mozilla Public License\s*/i, "MPL-").replace(/^\s*CC (BY|0)/i, (_, x) => (x === "0" ? "CC0" : "CC-BY")).trim()).filter(Boolean).join(" OR ");
  } else if (d.ecosystem === "Bioconductor") throw new Error("no license source for these packages");
  else return undefined;
  await cacheSet(key, found ?? "");
  return found;
}

export async function scanLicenses(a: { path?: string; limit?: number }): Promise<string> {
  const root = await rootOf(a.path), [{ deps, gaps }, accepted] = await Promise.all([collectDeps(root), AcceptedRisks.load(root)]);
  if (!deps.length) return gaps.length ? ["NOT CHECKED: dependencies exist but none could be resolved", "", "Not checked:", ...gapLines(gaps)].join("\n") : "NOTHING TO CHECK: no dependency files found";
  const failed: string[] = [];
  const looked = await mapLimit(deps, 10, async (dep) => {
    let license: string | undefined;
    try { license = await licenseOf(dep); } catch (e) { if (!(e instanceof NotFound)) { failed.push(dep.name); return undefined; } }
    return { dep, license: license ?? "", kind: licenseKind(license ?? "") };
  });
  const known = looked.filter((l) => l !== undefined);
  const flagged = known.filter((l) => l.kind !== "free" && l.kind !== "library" && !accepted.covers([`license-${l.dep.name}`], l.dep.name, `license of ${l.dep.name}`));
  flagged.sort((x, y) => Number(!!x.dep.dev) - Number(!!y.dep.dev) || KINDS.indexOf(y.kind) - KINDS.indexOf(x.kind) || x.dep.name.localeCompare(y.dep.name));
  const besides = `${accepted.used.length ? ` (besides ${accepted.used.length} accepted)` : ""}`, open = failed.length > 0 || gaps.length > 0;
  const status = flagged.length ? `REVIEW: ${flagged.length} of ${known.length} packages have a license to look at${besides}${open ? " (and part was not checked)" : ""}` : open ? `INCOMPLETE: no license to look at in the ${known.length} packages checked${besides}, but part was not checked` : `CLEAN: no license to look at in ${known.length} packages${besides}`;
  const count = Map.groupBy(known, (l) => l.license || "not stated"), limit = a.limit ?? 50, out = [status, `Scanned: ${root}`];
  out.push(`Licenses: ${[...count].sort((x, y) => y[1].length - x[1].length).slice(0, 12).map(([l, g]) => `${cell(l, 60)} ${g.length}`).join(", ")}${count.size > 12 ? ` and ${count.size - 12} other(s)` : ""}`);
  if (flagged.length) out.push("", ...table(["Package", "License", "What it means", "Where", "Id"], flagged.slice(0, limit).map((l) => [`${cell(l.dep.name)} ${cell(l.dep.version)}${l.dep.dev ? " (dev)" : ""}`, cell(l.license || "not stated", 80), MEANS[l.kind], where(l.dep), cell(`license-${l.dep.name}`)])));
  if (flagged.length > limit) out.push("", `${flagged.length - limit} more not shown; raise "limit" to see them.`);
  if (flagged.length) out.push("", "Development tools (dev) are normally not part of what you give to others, so they matter less. This compares what packages say about themselves; it is not legal advice.");
  if (accepted.used.length) out.push("", "Accepted:", ...accepted.used.map((u) => `  - ${cell(u, 260)}`));
  if (gaps.length) out.push("", "Not checked:", ...gapLines(gaps));
  if (failed.length) out.push("", `Could not be looked up: ${failed.slice(0, 10).map((n) => cell(n)).join(", ")}${failed.length > 10 ? ` and ${failed.length - 10} more` : ""}`);
  if (accepted.warnings.length) out.push("", "Warnings:", ...accepted.warnings.map((w) => `  - ${w}`));
  return out.join("\n");
}
