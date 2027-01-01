import { packageMeta } from "./compat.ts";
import { NotFound, cacheGet, cacheSet, getJson, getText, mapLimit } from "./http.ts";
import { type PackageRef, listedVersions } from "./intel.ts";
import { pyName } from "./lockfiles.ts";
import { satisfies } from "./ranges.ts";
import { compareVersions, isPrerelease } from "./versions.ts";

/** Services that already know the whole list. */
const KNOWN: Record<string, string> = { npm: "NPM", PyPI: "PYPI", "crates.io": "CARGO", Maven: "MAVEN" };
/** For these the list is put together here, from what each package says it needs. */
const WALKED = new Set(["npm", "PyPI", "Packagist", "RubyGems"]);
const MOST = 200;
export interface Brought { list: PackageRef[]; /** Not all of them: there were too many, or one could not be looked up. */ partly?: boolean }

/** The newest version that a requirement allows. */
export async function newestFor(ecosystem: string, name: string, spec: string): Promise<string | undefined> {
  const fits = (await listedVersions(ecosystem, name)).map((v) => v.version).filter((v) => satisfies(ecosystem, v, spec)).sort(compareVersions);
  return fits.findLast((v) => !isPrerelease(v)) ?? fits.at(-1);
}

async function walked(root: PackageRef): Promise<Brought> {
  const found = new Map<string, PackageRef>(); let partly = false, layer = [root];
  const id = (n: string) => (root.ecosystem === "PyPI" ? pyName(n) : n.toLowerCase());
  for (let depth = 0; layer.length && depth < 8; depth++) {
    const needs = (await mapLimit(layer, 8, async (p) => { const m = await packageMeta(p.ecosystem, p.name, p.version); if (!m) partly = true; return m?.needs ?? []; })).flat()
      // A marker is a condition, such as only on Windows. Those that need more than a version to judge are left in, except for optional extras.
      .filter((n) => !n.peer && !n.optional && !/\bextra\s*[=!]=/.test(n.marker ?? "") && !/^(npm|file|git|https?|workspace|link):|\//.test(n.spec) && id(n.name) !== id(root.name) && !found.has(id(n.name)));
    const fresh = [...new Map(needs.map((n) => [id(n.name), n])).values()], room = MOST - found.size;
    if (fresh.length > room) partly = true;
    layer = (await mapLimit(fresh.slice(0, room), 8, async (n) => {
      const version = await newestFor(root.ecosystem, n.name, n.spec || "*").catch((e) => { if (e instanceof NotFound) return undefined; throw e; });
      if (!version) { partly = true; return []; }
      return [{ ecosystem: root.ecosystem, name: n.name, version }];
    })).flat();
    for (const p of layer) found.set(id(p.name), p);
  }
  return { list: [...found.values()], ...(partly || layer.length ? { partly: true } : {}) };
}

/** The packages that are installed along with this one, when nothing else is installed yet. undefined = that cannot be looked up for this kind of package. */
export async function brings(root: PackageRef): Promise<Brought | undefined> {
  const { ecosystem, name, version } = root, system = KNOWN[ecosystem];
  if (!system && !WALKED.has(ecosystem) && ecosystem !== "Go") return undefined;
  const key = `brings:${ecosystem}:${name}@${version}`, hit = await cacheGet<Brought>(key);
  if (hit && hit.ageMs < 24 * 3600_000) return hit.value;
  let out: Brought | undefined;
  if (system) try {
    const nodes = (await getJson(`https://api.deps.dev/v3/systems/${system}/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:dependencies`)).nodes;
    if (!Array.isArray(nodes)) throw new Error("deps.dev gave an unexpected answer");
    out = { list: nodes.filter((n: any) => n?.relation !== "SELF" && n?.versionKey?.name && n.versionKey.version).slice(0, 1000).map((n: any) => ({ ecosystem, name: String(n.versionKey.name), version: String(n.versionKey.version) })) };
  } catch (e) { if (!(e instanceof NotFound)) throw e; /* A version from today is not in there yet. */ }
  if (!out && ecosystem === "Go") {
    const path = (s: string) => s.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`).split("/").map(encodeURIComponent).join("/");
    const mod = await getText(`https://proxy.golang.org/${path(name)}/@v/${path(`v${version}`)}.mod`);
    const lines = [...mod.matchAll(/^\s*(?:require\s+)?([\w.~-]+\.[\w.~-]+\/[^\s]+)\s+v(\d[\w.+-]*)\s*(?:\/\/.*)?$/gm)].filter((m) => !mod.slice(0, m.index).match(/^(replace|exclude|retract)\s*\([^)]*$/m));
    out = { list: lines.map((m) => ({ ecosystem, name: m[1]!, version: m[2]! })) };
  }
  if (!out && WALKED.has(ecosystem)) out = await walked(root);
  if (!out) throw new Error("the list is not public yet");
  await cacheSet(key, out);
  return out;
}
