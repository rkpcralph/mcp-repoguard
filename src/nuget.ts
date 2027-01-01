import { NotFound, cacheGet, cacheSet, getJson, mapLimit } from "./http.ts";
import { type PackageRef } from "./intel.ts";
import { isPrivateName } from "./lockfiles.ts";
import { compareVersions } from "./versions.ts";

interface Group { framework: string; needs: { name: string; version: string }[] }
const MOST = 400;

/** ".NETStandard2.0", "netstandard2.0", "net8.0-windows" and "net472" in one form. */
function kind(name: string): { family: "modern" | "standard" | "classic" | "any" | "other"; version: string } {
  const s = name.toLowerCase().replace(/^\./, "").replace(/,version=v?/, "").split("-")[0]!;
  const m = /^(netstandard|netcoreapp|netframework|net)(\d+(?:\.\d+)*)$/.exec(s);
  if (!m) return { family: !s || s === "any" ? "any" : "other", version: "0" };
  const [, family, v] = m as unknown as [string, string, string];
  if (family === "netstandard") return { family: "standard", version: v };
  if (family === "netcoreapp" || (family === "net" && v.includes(".") && Number(v.split(".")[0]) >= 5)) return { family: "modern", version: v };
  return { family: "classic", version: v.includes(".") ? v : [...v].join(".") };
}

/** The list that NuGet uses for this target framework. Without a known framework: the newest one. */
export function groupFor(groups: Group[], framework?: string): Group | undefined {
  const system = (f: string) => /^net\d[\d.]*-([a-z]+)/i.exec(f)?.[1]?.toLowerCase();
  // A list for iOS or Android says nothing about a program for another system.
  const all = groups.filter((g) => !system(g.framework) || system(g.framework) === system(framework ?? "")).map((g) => ({ g, k: kind(g.framework) })), want = framework ? kind(framework) : { family: "modern" as const, version: "99" };
  const best = (family: string, most: string) => all.filter(({ k }) => k.family === family && compareVersions(k.version, most) <= 0).sort((a, b) => compareVersions(a.k.version, b.k.version)).at(-1)?.g;
  const standard = want.family === "classic" ? (compareVersions(want.version, "4.6.1") >= 0 ? "2.0" : "1.2") : want.family === "standard" ? want.version : compareVersions(want.version, "3.0") >= 0 ? "2.1" : "2.0";
  return (want.family === "standard" ? undefined : best(want.family, want.version)) ?? best("standard", standard) ?? all.find(({ k }) => k.family === "any")?.g;
}

/** NuGet takes the lowest version a requirement allows, such as 1.2 in "[1.2, 2.0)". */
export function lowest(requirement: string): string | undefined {
  const v = /^\s*[[(]?\s*(\d[\w.-]*)/.exec(requirement)?.[1];
  if (!v) return undefined;
  const [numbers, ...rest] = v.split("-"), parts = numbers!.split(".");
  while (parts.length < 3) parts.push("0");
  if (parts.length > 3 && parts[3] === "0") parts.length = 3;
  return [parts.join("."), ...rest].join("-");
}

async function groupsOf(name: string, version: string): Promise<Group[]> {
  const key = `nuget:${name.toLowerCase()}@${version}`, hit = await cacheGet<Group[]>(key);
  if (hit) return hit.value;
  const { nuget } = await getJson(`https://api.deps.dev/v3/systems/nuget/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:requirements`);
  if (!Array.isArray(nuget?.dependencyGroups)) throw new Error("deps.dev gave an unexpected answer");
  const groups = nuget.dependencyGroups.map((g: any): Group => ({ framework: String(g.targetFramework ?? ""), needs: (g.dependencies ?? []).flatMap((d: any) => { const v = lowest(String(d.requirement ?? "")); return v ? [{ name: String(d.name), version: v }] : []; }) }));
  await cacheSet(key, groups);
  return groups;
}

export interface Along { list: (PackageRef & { via: string[] })[]; missed: string[]; reason?: string }
/** What these packages pull in together. As in NuGet, each package gets the lowest version that is enough for everything that asks for it. */
export async function nugetAlong(roots: PackageRef[], framework?: string): Promise<Along> {
  const id = (n: string) => n.toLowerCase(), missed = new Set<string>();
  interface Node { name: string; version: string; via: string[] }
  const own = new Map<string, Node>(roots.map((r) => [id(r.name), { name: r.name, version: r.version, via: [] }]));
  let reason: string | undefined, versions = new Map<string, string>(), reached = own;
  // A higher version can ask for other packages, so this is repeated until nothing changes.
  for (let round = 0; round < 20; round++) {
    reached = new Map(own);
    const highest = new Map<string, string>();
    for (let layer = [...own.values()]; layer.length;) {
      const lists = await mapLimit(layer, 8, async (p) => {
        try { return { p, needs: groupFor(await groupsOf(p.name, p.version), framework)?.needs ?? [] }; } catch (e) { missed.add(p.via[0] ?? p.name); if (!(e instanceof NotFound)) reason ??= (e as Error).message; return { p, needs: [] }; }
      });
      layer = [];
      for (const { p, needs } of lists) for (const n of needs) {
        const key = id(n.name);
        if (own.has(key) || isPrivateName(n.name)) continue;
        if (!highest.has(key) || compareVersions(n.version, highest.get(key)!) > 0) highest.set(key, n.version);
        if (reached.has(key)) continue;
        if (reached.size >= MOST) { missed.add(p.via[0] ?? p.name); continue; }
        const node = { name: n.name, version: versions.get(key) ?? n.version, via: [...p.via, p.name] };
        reached.set(key, node); layer.push(node);
      }
    }
    const stable = [...reached].every(([key, n]) => own.has(key) || n.version === highest.get(key));
    versions = highest;
    if (stable) break;
  }
  return { list: [...reached].filter(([k]) => !own.has(k)).map(([k, p]) => ({ ecosystem: "NuGet", ...p, version: versions.get(k) ?? p.version })), missed: [...missed], ...(reason ? { reason } : {}) };
}
