import { NotFound, cacheGet, cacheSet, getJson, getText, mapLimit } from "./http.ts";
import { registryInfo, releaseLine, resultKey } from "./intel.ts";
import { type Collected, type Dep, type User, pyName } from "./lockfiles.ts";
import { markerApplies, pepSatisfies, satisfies } from "./ranges.ts";

interface Need { name: string; spec: string; peer?: boolean; optional?: boolean; marker?: string }
interface Meta { needs: Need[]; python?: string; php?: string; ruby?: string; rust?: string; refuses?: Record<string, string> }
/** The ecosystems whose packages publish what they need in a way that can be compared. */
export const COMPARED = ["npm", "PyPI", "Packagist", "RubyGems", "crates.io"];

/**
 * ok        everything that uses it, and everything it uses, accepts the new version
 * limit     the project's own version limit has to be changed first
 * held      npm keeps an old copy, because a package that uses it does not accept the new version
 * conflict  another package does not accept it, so the upgrade fails or breaks that package
 * unknown   could not be checked
 */
export type CompatState = "ok" | "limit" | "held" | "conflict" | "unknown";
export interface Compat { state: CompatState; notes: string[]; checked: number }
export interface Step { dep: Dep; version: string }
const WORST: CompatState[] = ["ok", "unknown", "limit", "held", "conflict"];
export const worse = (a: CompatState, b: CompatState) => WORST.indexOf(a) - WORST.indexOf(b);

/** What a published version requires. undefined = that version does not exist. */
export async function packageMeta(ecosystem: string, name: string, version: string): Promise<Meta | undefined> {
  const key = `meta:${ecosystem}:${name}@${version}`;
  const hit = await cacheGet<Meta>(key);
  if (hit) return hit.value;
  let meta: Meta;
  try {
    if (ecosystem === "npm") {
      const d = await getJson(`https://registry.npmjs.org/${encodeURIComponent(name).replace("%40", "@")}/${encodeURIComponent(version)}`);
      const read = (o: any, extra: Partial<Need> = {}) => Object.entries<any>(o ?? {}).map(([n, spec]): Need => ({ name: n, spec: String(spec), ...extra }));
      meta = { needs: [
        ...read(d.dependencies), ...read(d.optionalDependencies),
        ...read(d.peerDependencies, { peer: true }).map((n) => (d.peerDependenciesMeta?.[n.name]?.optional ? { ...n, optional: true } : n)),
      ] };
    } else if (ecosystem === "Packagist") {
      if (!/^[\w.-]+\/[\w.-]+$/.test(name)) return undefined;
      const id = name.toLowerCase(), same = (v: unknown) => String(v).replace(/^v/, "") === version;
      // The first entry is complete; later ones only hold what changed since the one before.
      let full: Record<string, any> = {}, hit: Record<string, any> | undefined;
      for (const v of (await getJson(`https://repo.packagist.org/p2/${id}.json`)).packages?.[id] ?? []) {
        full = Object.fromEntries(Object.entries({ ...full, ...v }).filter(([, x]) => x !== "__unset"));
        if (same(full.version)) { hit = full; break; }
      }
      if (!hit) return undefined;
      const needs = Object.entries<any>(hit.require ?? {});
      const php = needs.find(([n]) => n === "php")?.[1], refuses = Array.isArray(hit.conflict) ? undefined : hit.conflict;
      meta = { needs: needs.filter(([n]) => n.includes("/")).map(([n, spec]) => ({ name: n, spec: String(spec) })), ...(php ? { php: String(php) } : {}), ...(refuses ? { refuses } : {}) };
    } else if (ecosystem === "RubyGems") {
      if (!/^[\w.-]+$/.test(name)) return undefined;
      // One line per version, such as "1.4.0 racc:~> 1.4,x:>= 1&< 3|checksum:…,ruby:>= 2.7". Ready-built ones have the system behind the version.
      const lines = (await getText(`https://index.rubygems.org/info/${name}`)).split("\n");
      const line = lines.findLast((l) => l.startsWith(`${version} `)) ?? lines.findLast((l) => l.startsWith(`${version}-`));
      if (!line) return undefined;
      const [needs = "", extra = ""] = line.slice(line.indexOf(" ") + 1).split("|");
      const read = (s: string) => s.split(",").flatMap((p): Need[] => { const i = p.indexOf(":"); return i > 0 ? [{ name: p.slice(0, i), spec: p.slice(i + 1).split("&").join(", ") }] : []; });
      const ruby = read(extra).find((n) => n.name === "ruby")?.spec;
      meta = { needs: read(needs).filter((n) => n.name !== "bundler"), ...(ruby ? { ruby } : {}) };
    } else if (ecosystem === "crates.io") {
      if (!/^[\w-]+$/.test(name)) return undefined;
      const n = name.toLowerCase(), folder = n.length < 3 ? n.length : n.length === 3 ? `3/${n[0]}` : `${n.slice(0, 2)}/${n.slice(2, 4)}`;
      const line = (await getText(`https://index.crates.io/${folder}/${n}`)).split("\n").filter(Boolean).map((l): any => JSON.parse(l)).find((v) => v.vers === version);
      if (!line) return undefined;
      meta = { needs: (line.deps ?? []).filter((d: any) => d.kind !== "dev").map((d: any) => ({ name: d.package ?? d.name, spec: d.req, ...(d.optional ? { optional: true } : {}) })), ...(line.rust_version ? { rust: line.rust_version } : {}) };
    } else {
      const { info } = await getJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`);
      meta = { ...(info.requires_python ? { python: info.requires_python } : {}), needs: (info.requires_dist ?? []).flatMap((r: string): Need[] => {
        const m = /^([\w.-]+)\s*(?:\[[^\]]*\])?\s*\(?([^;()]*)\)?\s*(?:;(.*))?$/.exec(r);
        return m ? [{ name: m[1]!, spec: m[2]!.trim(), ...(m[3] ? { marker: m[3].trim() } : {}) }] : [];
      }) };
    }
  } catch (e) {
    if (e instanceof NotFound) return undefined;
    throw e;
  }
  await cacheSet(key, meta);
  return meta;
}

/**
 * Judges a set of upgrades as if they were all installed together, from the requirements the packages publish.
 * It cannot tell whether the new version behaves differently: that takes the project's tests.
 */
export async function checkPlan(project: Collected, steps: Step[], warnings: string[]): Promise<Map<string, Compat>> {
  const planned = new Map(steps.map((s) => [resultKey(s.dep), s.version]));
  const at = (d: Dep) => planned.get(resultKey(d)) ?? d.version;
  const out = new Map<string, Compat>();
  await mapLimit(steps, 4, async ({ dep, version }) => {
    const eco = dep.ecosystem;
    const result: Compat = { state: "ok", notes: [], checked: 0 };
    out.set(resultKey(dep), result);
    const say = (state: CompatState, note: string) => {
      if (worse(state, result.state) > 0) result.state = state;
      if (!result.notes.includes(note)) result.notes.push(note);
    };
    if (!COMPARED.includes(eco)) return say("unknown", `the ${eco} tool itself reports conflicts when you upgrade`);
    const norm = (n: string) => (eco === "PyPI" ? pyName(n) : eco === "Packagist" ? n.toLowerCase() : n);
    try {
      const target = await packageMeta(eco, dep.name, version);
      if (!target) return say("conflict", `version ${version} is not published on ${eco}`);

      for (const d of project.declared) {
        if (d.ecosystem !== eco || norm(d.name) !== norm(dep.name) || /^===?[^,*]+$/.test(d.spec)) continue; // an exact pin is replaced by the upgrade itself
        // Rust projects can hold several versions of one package, each with its own limit.
        if (eco === "crates.io" && satisfies(eco, dep.version, d.spec) !== true) continue;
        if (satisfies(eco, version, d.spec) === false) say("limit", `${d.file} only allows ${d.name}${eco === "PyPI" ? "" : " "}${d.spec}: change that limit first`);
      }

      // With an environment or lockfile in the picture, a plain requirements file adds nothing.
      const graph = dep.origins.filter((o) => o.manager !== "pip");
      for (const origin of graph.length ? graph : dep.origins) {
        const members = project.deps.filter((d) => d.ecosystem === eco && d.origins.some((o) => o.file === origin.file && !(o.expected && o.via))); // what is only expected to come along moves with the package that brings it
        const byName = Map.groupBy(members, (d) => norm(d.name));
        const python = project.pythons.get(origin.file);

        if (origin.manager === "pip") say("unknown", `only compared with what ${origin.file} lists; a .venv or lockfile shows the rest`);
        else if (eco !== "PyPI" && origin.direct === undefined && !origin.usedBy?.length) say("unknown", `${origin.file} does not show what uses it`);

        // 1. Do the packages that use it accept the new version?
        const users: User[] = origin.manager === "pip" ? members.filter((d) => d !== dep).slice(0, 200) : origin.usedBy ?? [];
        await mapLimit(users, 8, async (u) => {
          if (u.hidden) return say("unknown", `${u.name} uses it but is private, so it was not looked up`);
          const self = members.find((d) => d.name === u.name && d.version === u.version);
          const now = self ? at(self) : u.version;
          const needs = (await packageMeta(eco, u.name, now))?.needs;
          if (!needs) return origin.manager === "pip" ? undefined : say("unknown", `${u.name} ${now} is not in the public registry`);
          const about = needs.filter((n) => norm(n.name) === norm(dep.name)), these = eco === "crates.io" ? about.filter((n) => satisfies(eco, dep.version, n.spec)) : [];
          for (const need of these.length ? these : about) {
            const applies = markerApplies(need.marker, python);
            if (applies === false) continue;
            result.checked++;
            const fits = satisfies(eco, version, need.spec);
            if (fits === undefined) { say("unknown", `${u.name} ${now} asks for "${need.spec}", which could not be judged`); continue; }
            if (fits) continue;
            const maybe = applies === undefined ? " (on some systems)" : "";
            const latest = await registryInfo(eco, u.name).catch(() => undefined);
            const newer = latest && latest.latest !== now ? (await packageMeta(eco, u.name, latest.latest).catch(() => undefined))?.needs.find((n) => norm(n.name) === norm(dep.name)) : undefined;
            const way = !latest || latest.latest === now ? `${u.name} has no newer version yet`
              : !newer || satisfies(eco, version, newer.spec) ? `upgrade ${u.name} to ${latest.latest} together with it` : `the latest ${u.name} (${latest.latest}) does not accept it either`;
            if ((eco === "npm" && !need.peer) || (eco === "crates.io" && releaseLine(eco, version) !== releaseLine(eco, dep.version))) say("held", `${u.name} ${now} needs ${need.spec} and keeps its own old copy${maybe}: ${way}`);
            else say("conflict", `${u.name} ${now} needs ${dep.name} ${need.spec}${maybe}: ${way}`);
          }
        });

        // 2. Do the packages it uses fit what is installed?
        for (const need of target.needs) {
          const applies = markerApplies(need.marker, python);
          if (applies === false || eco === "crates.io" || (eco === "npm" && !need.peer)) continue; // npm and Cargo add a fitting copy themselves
          const have = byName.get(norm(need.name));
          if (!have) { if (applies && !need.optional && eco !== "Packagist" && eco !== "RubyGems") say("ok", `also needs ${need.name}${need.spec ? ` ${need.spec}` : ""}, which is not installed yet`); continue; }
          result.checked++;
          if (have.every((d) => satisfies(eco, at(d), need.spec) === false)) {
            const versions = have.map(at).join(", ");
            say("conflict", `it needs ${need.name} ${need.spec}${applies === undefined ? " (on some systems)" : ""}, but ${versions} is installed: upgrade ${need.name} together with it`);
          }
        }
        // 3. PHP packages can also refuse versions of packages they do not need themselves.
        for (const [name, spec] of Object.entries(target.refuses ?? {})) for (const d of byName.get(norm(name)) ?? []) {
          result.checked++;
          if (satisfies(eco, at(d), String(spec))) say("conflict", `it refuses ${d.name} ${spec}, and ${at(d)} is installed: upgrade ${d.name} together with it`);
        }
        // A package that is being upgraded too is judged by what its new version says, in its own turn.
        for (const d of members) for (const [name, spec] of Object.entries(d === dep || planned.has(resultKey(d)) ? {} : d.refuses ?? {})) if (norm(name) === norm(dep.name)) {
          result.checked++;
          if (satisfies(eco, version, String(spec))) say("conflict", `${d.name} ${d.version} refuses ${dep.name} ${spec}`);
        }
        if (target.php) {
          const php = project.phps.get(origin.file), fits = php && satisfies(eco, php.version, target.php);
          if (fits) result.checked++;
          else if (php?.fixed && fits === false) say("conflict", `it needs PHP ${target.php}, but this project is set to ${php.version}`);
          else say("unknown", php ? `it needs PHP ${target.php}, and composer.json also accepts ${php.version}: check which PHP the server runs` : `it needs PHP ${target.php}, and composer.json does not say which PHP it uses`);
        }
        if (target.ruby) {
          const ruby = project.rubies.get(origin.file), fits = ruby && satisfies(eco, ruby, target.ruby);
          if (fits) result.checked++;
          else if (fits === false) say("conflict", `it needs Ruby ${target.ruby}, but ${origin.file} has ${ruby}`);
          else if (!/^>= 0$/.test(target.ruby)) say("unknown", `it needs Ruby ${target.ruby}, and ${origin.file} does not say which Ruby it uses`);
        }
        if (target.rust) say("ok", `it needs Rust ${target.rust} or newer`);
        if (target.python) {
          if (!python) say("unknown", `it needs Python ${target.python}, and this project does not say which Python it uses`);
          else { result.checked++; if (pepSatisfies(python, target.python) === false) say("conflict", `it needs Python ${target.python}, but ${origin.file} has ${python}`); }
        }
      }
    } catch (e) {
      say("unknown", "could not be checked");
      warnings.push(`Compatibility of ${dep.name} ${version} could not be checked (${(e as Error).message})`);
    }
  });
  return out;
}
