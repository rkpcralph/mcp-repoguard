import { brings } from "./brings.ts";
import { NotFound, mapLimit } from "./http.ts";
import { type Collected, type Loose, isPrivateName, pyName } from "./lockfiles.ts";
import { compareVersions } from "./versions.ts";

const fits = (pattern: string, name: string) => { const [g, a] = pattern.split(":"), [group, artifact] = name.split(":"); return (g === "*" || g === group) && (a === "*" || a === artifact); };

async function look(project: Collected, l: Loose): Promise<void> {
  const same = (n: string) => (l.ecosystem === "PyPI" ? pyName(n) : n);
  const own = project.deps.filter((d) => d.ecosystem === l.ecosystem && d.origins.some((o) => o.file === l.file && !o.via));
  if (!own.length) return;
  const listed = new Set([...own.map((d) => same(d.name)), ...project.declared.filter((d) => d.file === l.file).map((d) => same(d.name)), ...project.unresolved.filter((u) => u.file === l.file).map((u) => same(u.name))]);
  const missed: string[] = [], found = new Map<string, { name: string; version: string; via: string; dev: boolean }>();
  let reason = "";
  const lists = await mapLimit(own, 8, async (d) => {
    try {
      const b = await brings(d);
      if (!b || b.partly) missed.push(d.name);
      return { d, list: b?.list ?? [] };
    } catch (e) { missed.push(d.name); if (!(e instanceof NotFound)) reason ||= (e as Error).message; return { d, list: [] }; }
  });
  for (const { d, list } of lists) for (const p of list) {
    if (listed.has(same(p.name)) || isPrivateName(p.name) || l.excluded?.get(d.name)?.some((x) => fits(x, p.name))) continue;
    const version = l.managed?.get(p.name) ?? p.version;
    // pip installs one version, and the package with the strictest limit decides which. For Maven that is not certain, so every version is checked.
    const key = l.ecosystem === "PyPI" ? same(p.name) : `${p.name}@${version}`, have = found.get(key);
    if (!have) found.set(key, { name: p.name, version, via: d.name, dev: !!d.dev });
    else {
      if (!d.dev) have.dev = false;
      if (compareVersions(version, have.version) < 0) { have.version = version; have.via = d.name; }
    }
  }
  for (const { name, version, via, dev } of found.values()) {
    const origin = { file: l.file, manager: l.manager, direct: false, via: [via], ...(l.ecosystem === "PyPI" ? { expected: true } : {}) };
    const have = project.deps.find((d) => d.ecosystem === l.ecosystem && same(d.name) === same(name) && d.version === version);
    if (have) { have.origins.push(origin); if (!dev) delete have.dev; } else project.deps.push({ ecosystem: l.ecosystem, name, version, ...(dev ? { dev: true } : {}), origins: [origin] });
  }
  const gap = l.gap ?? { file: l.file, reason: "" };
  if (!l.gap) project.gaps.push(gap);
  const some = `${missed.slice(0, 5).join(", ")}${missed.length > 5 ? ` and ${missed.length - 5} more` : ""}`;
  gap.reason = `${l.ecosystem === "Maven" ? "Maven has no lockfile" : "no lockfile or .venv"}: ${missed.length === own.length && !found.size ? "only the packages listed here were checked, because what they pull in could not be looked up" : `what the packages pull in was looked up, but ${l.ecosystem === "Maven" ? "Maven can choose other versions" : "your install can have other versions"}${missed.length ? `; not (fully) known for ${some}` : ""}`}${reason ? ` (${reason})` : ""}`;
}

/** Adds the packages that come along with those in files without a lockfile. The result stays incomplete: these are the likely versions, not the installed ones. */
export async function addPulled(project: Collected): Promise<void> {
  for (const l of project.loose) await look(project, l);
}
