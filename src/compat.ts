import { NotFound, cacheGet, cacheSet, getJson, mapLimit } from "./http.ts";
import { registryInfo, resultKey } from "./intel.ts";
import { type Collected, type Dep, type User, pyName } from "./lockfiles.ts";
import { markerApplies, pepSatisfies, satisfies } from "./ranges.ts";

interface Need { name: string; spec: string; peer?: boolean; optional?: boolean; marker?: string }
interface Meta { needs: Need[]; python?: string }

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
    if (eco !== "npm" && eco !== "PyPI") return say("unknown", eco === "Packagist" && /^[\w.-]+\/[\w.-]+$/.test(dep.name) && /^[\w.+-]+$/.test(version) ? `check it with: composer why-not ${dep.name} ${version}` : `the ${eco} tool itself reports conflicts when you upgrade`);
    const norm = (n: string) => (eco === "PyPI" ? pyName(n) : n);
    try {
      const target = await packageMeta(eco, dep.name, version);
      if (!target) return say("conflict", `version ${version} is not published on ${eco}`);

      for (const d of project.declared) {
        if (d.ecosystem !== eco || norm(d.name) !== norm(dep.name) || /^===?[^,*]+$/.test(d.spec)) continue; // an exact pin is replaced by the upgrade itself
        if (satisfies(eco, version, d.spec) === false) say("limit", `${d.file} only allows ${d.name}${d.spec}: change that limit first`);
      }

      // With an environment or lockfile in the picture, a plain requirements file adds nothing.
      const graph = dep.origins.filter((o) => o.manager !== "pip");
      for (const origin of graph.length ? graph : dep.origins) {
        const members = project.deps.filter((d) => d.ecosystem === eco && d.origins.some((o) => o.file === origin.file));
        const byName = Map.groupBy(members, (d) => norm(d.name));
        const python = project.pythons.get(origin.file);

        if (origin.manager === "pip") say("unknown", `only compared with what ${origin.file} lists; a .venv or lockfile shows the rest`);
        else if (eco === "npm" && origin.direct === undefined && !origin.usedBy?.length) say("unknown", `${origin.file} does not show what uses it`);

        // 1. Do the packages that use it accept the new version?
        const users: User[] = origin.manager === "pip" ? members.filter((d) => d !== dep).slice(0, 200) : origin.usedBy ?? [];
        await mapLimit(users, 8, async (u) => {
          if (u.hidden) return say("unknown", `${u.name} uses it but is private, so it was not looked up`);
          const self = members.find((d) => d.name === u.name && d.version === u.version);
          const now = self ? at(self) : u.version;
          const needs = (await packageMeta(eco, u.name, now))?.needs;
          if (!needs) return origin.manager === "pip" ? undefined : say("unknown", `${u.name} ${now} is not in the public registry`);
          for (const need of needs) {
            if (norm(need.name) !== norm(dep.name)) continue;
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
            if (eco === "npm" && !need.peer) say("held", `${u.name} ${now} needs ${need.spec} and keeps its own old copy${maybe}: ${way}`);
            else say("conflict", `${u.name} ${now} needs ${dep.name} ${need.spec}${maybe}: ${way}`);
          }
        });

        // 2. Do the packages it uses fit what is installed?
        for (const need of target.needs) {
          const applies = markerApplies(need.marker, python);
          if (applies === false || (eco === "npm" && !need.peer)) continue; // npm installs a fitting copy next to it
          const have = byName.get(norm(need.name));
          if (!have) { if (applies && !need.optional) say("ok", `also needs ${need.name}${need.spec ? ` ${need.spec}` : ""}, which is not installed yet`); continue; }
          result.checked++;
          if (have.every((d) => satisfies(eco, at(d), need.spec) === false)) {
            const versions = have.map(at).join(", ");
            say("conflict", `it needs ${need.name} ${need.spec}${applies === undefined ? " (on some systems)" : ""}, but ${versions} is installed: upgrade ${need.name} together with it`);
          }
        }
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
