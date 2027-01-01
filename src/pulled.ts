import { brings } from "./brings.ts";
import { NotFound, mapLimit } from "./http.ts";
import { type Collected, type Loose, isPrivateName, pyName } from "./lockfiles.ts";
import { completePoms, mavenAlong } from "./maven.ts";
import { nugetAlong } from "./nuget.ts";
import { compareVersions } from "./versions.ts";

/** Replaces "not checked" by what is known now. It stays a gap: these are likely versions. */
function tell(project: Collected, l: Loose, start: string, other: string, missed: string[], none: boolean, reason?: string) {
  const gap = l.gap ?? { file: l.file, reason: "" };
  if (!l.gap) project.gaps.push(gap);
  const some = `${missed.slice(0, 5).join(", ")}${missed.length > 5 ? ` and ${missed.length - 5} more` : ""}`;
  gap.reason = `${start}: ${none ? "only the packages listed here were checked, because what they pull in could not be looked up" : `what the packages pull in was looked up, but ${other} can ${other === "your install" ? "have" : "choose"} other versions${missed.length ? `; not (fully) known for ${some}` : ""}`}${reason ? ` (${reason})` : ""}`;
}

async function lookNuget(project: Collected, l: Loose, frameworks: string[]): Promise<void> {
  const own = project.deps.filter((d) => d.ecosystem === "NuGet" && d.origins.some((o) => o.file === l.file && !o.via)), missed = new Set<string>();
  let reason: string | undefined, found = 0;
  for (const framework of (frameworks.length ? frameworks : [undefined]).slice(0, 4)) {
    const along = await nugetAlong(own, framework);
    reason ??= along.reason; found += along.list.length;
    for (const m of along.missed) missed.add(m);
    for (const { name, version, via } of along.list) {
      const have = project.deps.find((d) => d.ecosystem === "NuGet" && d.name.toLowerCase() === name.toLowerCase() && d.version === version);
      if (have?.origins.some((o) => o.file === l.file)) continue;
      const origin = { file: l.file, manager: l.manager, direct: false, via };
      if (have) have.origins.push(origin); else project.deps.push({ ecosystem: "NuGet", name, version, origins: [origin] });
    }
  }
  tell(project, l, "no packages.lock.json", "NuGet", [...missed], !found && missed.size === own.length, reason);
}

async function lookMaven(project: Collected, l: Loose): Promise<void> {
  const own = project.deps.filter((d) => d.ecosystem === "Maven" && d.origins.some((o) => o.file === l.file && !o.via));
  if (!own.length) return;
  const { list, missed, reason } = await mavenAlong(own.map((d) => ({ name: d.name, version: d.version, dev: !!d.dev })), l.managed, l.excluded, l.never);
  for (const { name, version, via, dev } of list) {
    const from = l.managed?.get(name) === version ? l.from?.get(name) : undefined, origin = { file: l.file, manager: l.manager, direct: false, via, ...(from ? { from } : {}) };
    const have = project.deps.find((d) => d.ecosystem === "Maven" && d.name === name && d.version === version);
    if (have) { have.origins.push(origin); if (!dev) delete have.dev; } else project.deps.push({ ecosystem: "Maven", name, version, ...(dev ? { dev: true } : {}), origins: [origin] });
  }
  tell(project, l, "Maven has no lockfile", "Maven", missed, missed.length === own.length && !list.length, reason);
}

async function lookPython(project: Collected, l: Loose): Promise<void> {
  const own = project.deps.filter((d) => d.ecosystem === "PyPI" && d.origins.some((o) => o.file === l.file && !o.via));
  if (!own.length) return;
  const listed = new Set([...own.map((d) => pyName(d.name)), ...project.declared.filter((d) => d.file === l.file).map((d) => pyName(d.name)), ...project.unresolved.filter((u) => u.file === l.file).map((u) => pyName(u.name))]);
  const missed: string[] = [], found = new Map<string, { name: string; version: string; via: string }>();
  let reason: string | undefined;
  const lists = await mapLimit(own, 8, async (d) => {
    try {
      const b = await brings(d);
      if (!b || b.partly) missed.push(d.name);
      return { d, list: b?.list ?? [] };
    } catch (e) { missed.push(d.name); if (!(e instanceof NotFound)) reason ??= (e as Error).message; return { d, list: [] }; }
  });
  for (const { d, list } of lists) for (const p of list) {
    if (listed.has(pyName(p.name)) || isPrivateName(p.name)) continue;
    // pip installs one version, and the package with the strictest limit decides which.
    const have = found.get(pyName(p.name));
    if (!have || compareVersions(p.version, have.version) < 0) found.set(pyName(p.name), { name: have?.name ?? p.name, version: p.version, via: d.name });
  }
  for (const { name, version, via } of found.values()) {
    const origin = { file: l.file, manager: l.manager, direct: false, via: [via], expected: true };
    const have = project.deps.find((d) => d.ecosystem === "PyPI" && pyName(d.name) === pyName(name) && d.version === version);
    if (have) { have.origins.push(origin); delete have.dev; } else project.deps.push({ ecosystem: "PyPI", name, version, origins: [origin] });
  }
  tell(project, l, "no lockfile or .venv", "your install", missed, missed.length === own.length && !found.size, reason);
}

/** Adds the packages that come along with those in files without a lockfile. The result stays incomplete: these are the likely versions, not the installed ones. */
export async function addPulled(project: Collected): Promise<void> {
  await completePoms(project);
  const frameworks = [...new Set(project.loose.flatMap((l) => l.frameworks ?? []))];
  // A file with the versions of several projects does not say what those are built for.
  for (const l of project.loose) await (l.ecosystem === "NuGet" ? lookNuget(project, l, l.frameworks?.length ? l.frameworks : frameworks) : l.ecosystem === "Maven" ? lookMaven(project, l) : lookPython(project, l));
}
