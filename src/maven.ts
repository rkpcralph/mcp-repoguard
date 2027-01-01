import { posix } from "node:path";
import { NotFound, cacheGet, cacheSet, getJson, getText, mapLimit } from "./http.ts";
import { type Collected, type Loose, isPrivateName } from "./lockfiles.ts";
import { type Pom, type PomDep, filler, readPom } from "./pom.ts";
import { limited } from "./safe.ts";

const CENTRAL = "https://repo.maven.apache.org/maven2";
const EXACT = /^\d[\w.+-]{0,99}$/;
/** A version, and the public parent or BOM that sets it. Without `from` the project sets it itself. */
interface Set_ { version: string; from?: string; excluded?: string[] }
interface Level { pom: Pom; /** The file in the project. undefined = it came from Maven Central. */ file?: string }
interface Whole { managed: Map<string, Set_>; deps: (PomDep & { from?: string })[]; fill: (v?: string) => string | undefined }

/** Works out which versions the parents and BOMs of the project's pom.xml files set, in the same order as Maven. */
class Resolver {
  private remote = new Map<string, Promise<Pom>>();
  private boms = new Map<string, Promise<Map<string, Set_>>>();
  /** What could not be read, per pom.xml. */
  missing = new Set<string>();
  private local: Map<string, Pom>;
  constructor(local: Map<string, Pom>) { this.local = local; }

  private fetch(name: string, version: string): Promise<Pom> {
    const id = `${name}:${version}`;
    if (!this.remote.has(id)) this.remote.set(id, (async () => {
      const [group, artifact] = name.split(":");
      if (!/^[\w-]+(\.[\w-]+)*:[\w-]+(\.[\w-]+)*$/.test(name) || !/^\w[\w.+-]{0,99}$/.test(version)) throw new Error("has no normal name or version");
      if (isPrivateName(name)) throw new Error("is private, so it was not looked up");
      const key = `pom:${id}`, hit = await cacheGet<string>(key);
      const text = hit?.value ?? await getText(`${CENTRAL}/${group!.replaceAll(".", "/")}/${artifact}/${version}/${artifact}-${version}.pom`);
      if (!hit) await cacheSet(key, text);
      return limited(text.length, () => readPom(text));
    })());
    return this.remote.get(id)!;
  }
  private miss(name: string, e: unknown) { this.missing.add(`${name} ${e instanceof NotFound ? "is not on Maven Central" : (e as Error).message}`); }

  /** The file itself, its parent, the parent of that, and so on. */
  private async chain(start: Level): Promise<Level[]> {
    const out = [start], seen = new Set<string>();
    for (let at = start; at.pom.parent && out.length < 20;) {
      const { name, version, path } = at.pom.parent;
      if (seen.has(name)) break;
      seen.add(name);
      let next: Level | undefined;
      if (at.file && path) {
        const near = posix.join(posix.dirname(at.file), path), file = [near, posix.join(near, "pom.xml")].find((f) => this.local.has(f));
        const pom = file && this.local.get(file);
        if (pom && `${pom.group}:${pom.artifact}` === name) next = { pom, file };
      }
      try { next ??= { pom: await this.fetch(name, version) }; } catch (e) { this.miss(name, e); break; }
      out.push(next); at = next;
    }
    return out;
  }

  async whole(start: Level, depth = 0): Promise<Whole> {
    const levels = await this.chain(start), first = levels[0]!.pom;
    const props = new Map(levels.toReversed().flatMap((l) => [...l.pom.props]));
    for (const p of ["project.", "pom.", ""]) for (const [k, v] of [["version", first.version], ["groupId", first.group], ["artifactId", first.artifact], ["parent.version", first.parent?.version]] as const) if (v && (p || k === "version")) props.set(p + k, v);
    const fill = filler(props);
    // Everything that comes from outside is named after the first parent from outside, because that is the one to upgrade.
    const outside = levels.findIndex((l) => !l.file), from = (i: number) => (outside >= 0 && i >= outside ? levels[outside - 1]?.pom.parent?.name : undefined);
    const managed = new Map<string, Set_>(), imports: { name: string; version: string; from?: string }[] = [];
    levels.forEach(({ pom }, i) => { for (const d of pom.managed) {
      const name = fill(d.name)!, version = fill(d.version);
      if (!version) continue;
      if (d.scope === "import") { if (!imports.some((x) => x.name === name)) imports.push({ name, version, from: from(i) ?? name }); } else if (!managed.has(name)) managed.set(name, { version, from: from(i), ...(d.excluded ? { excluded: d.excluded.map((x) => fill(x)!) } : {}) });
    } });
    if (depth < 5) {
      const lists = await mapLimit(imports, 8, async (b) => {
        const id = `${b.name}:${b.version}`;
        if (!this.boms.has(id)) this.boms.set(id, (async () => {
          const own = [...this.local].find(([, p]) => `${p.group}:${p.artifact}` === b.name);
          return (await this.whole(own ? { pom: own[1], file: own[0] } : { pom: await this.fetch(b.name, b.version) }, depth + 1)).managed;
        })());
        try { return { b, list: await this.boms.get(id)! }; } catch (e) { this.miss(b.name, e); return { b, list: new Map<string, Set_>() }; }
      });
      // What a file says itself goes before what it imports, and the first import goes before the next.
      for (const { b, list } of lists) for (const [name, s] of list) if (!managed.has(name)) managed.set(name, { ...s, from: b.from });
    }
    // Parents also hand down the packages they ask for themselves.
    const deps = levels.flatMap(({ pom }, i) => (i ? pom.deps.map((d) => ({ ...d, name: fill(d.name)!, from: from(i) })) : []));
    return { managed, deps, fill };
  }
}

/** Finds the versions that a pom.xml leaves to a parent or BOM, and adds those packages to the project. */
export async function completePoms(project: Collected): Promise<void> {
  const local = project.poms;
  for (const l of project.loose.filter((l): l is Loose & { open: NonNullable<Loose["open"]> } => !!l.open)) {
    const pom = local.get(l.file);
    if (!pom) continue;
    const resolver = new Resolver(local), { managed, deps, fill } = await resolver.whole({ pom, file: l.file });
    const add = (name: string, version: string | undefined, dev: boolean, from?: string) => {
      const set = version ? { version: fill(version)!, from } : managed.get(name);
      if (!set || !EXACT.test(set.version) || !/^[\w.-]+:[\w.-]+$/.test(name) || isPrivateName(name)) return false;
      const origin = { file: l.file, manager: l.manager, direct: true, ...(set.from ? { from: set.from } : {}) };
      const have = project.deps.find((d) => d.ecosystem === "Maven" && d.name === name && d.version === set.version);
      if (have) { if (!have.origins.some((o) => o.file === l.file)) have.origins.push(origin); if (!dev) delete have.dev; } else project.deps.push({ ecosystem: "Maven", name, version: set.version, ...(dev ? { dev: true } : {}), origins: [origin] });
      return true;
    };
    for (const o of l.open) if (add(fill(o.name)!, o.version, o.dev)) { const i = project.gaps.indexOf(o.gap); if (i >= 0) project.gaps.splice(i, 1); }
    const own = new Set([...pom.deps.map((d) => fill(d.name)), ...l.open.map((o) => fill(o.name))]);
    // A module of the same project is not a public package.
    const mine = new Set([...local.values()].map((p) => `${p.group}:${p.artifact}`));
    for (const d of deps) if (!own.has(d.name) && !mine.has(d.name)) { own.add(d.name); if (!add(d.name, d.version, d.scope === "test", d.from)) project.gaps.push({ file: l.file, reason: `${d.name}: comes from a parent, but its version could not be found` }); }
    l.managed = new Map([...managed].flatMap(([name, s]) => (EXACT.test(s.version) ? [[name, s.version] as const] : [])));
    l.never = new Map([...managed].flatMap(([name, s]) => (s.excluded ? [[name, s.excluded] as const] : [])));
    l.from = new Map([...managed].flatMap(([name, s]) => (s.from ? [[name, s.from] as const] : [])));
    if (resolver.missing.size) project.gaps.push({ file: l.file, reason: `not every parent or BOM could be read: ${[...resolver.missing].slice(0, 3).join("; ")}${resolver.missing.size > 3 ? `; and ${resolver.missing.size - 3} more` : ""}` });
  }
}

interface Graph { nodes: { name: string; version: string }[]; /** Per node, the nodes it asks for. */ needs: number[][] }
async function graphOf(name: string, version: string): Promise<Graph> {
  const key = `graph:${name}@${version}`, hit = await cacheGet<Graph>(key);
  if (hit) return hit.value;
  const d = await getJson(`https://api.deps.dev/v3/systems/MAVEN/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:dependencies`);
  if (!Array.isArray(d.nodes) || !d.nodes[0]?.versionKey) throw new Error("deps.dev gave an unexpected answer");
  const nodes = d.nodes.slice(0, 2000).map((n: any) => ({ name: String(n.versionKey?.name), version: String(n.versionKey?.version) })), needs: number[][] = nodes.map(() => []);
  for (const e of d.edges ?? []) if (nodes[e.toNode] && needs[e.fromNode] && e.toNode) needs[e.fromNode]!.push(e.toNode);
  // The package itself also lists what it only needs to be built or tested. Maven does not hand that on.
  if (needs[0]!.length) try {
    const own: any[] = (await getJson(`https://api.deps.dev/v3/systems/MAVEN/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:requirements`)).maven?.dependencies ?? [];
    const kept = new Set(own.filter((d) => !/^(provided|test|system)$/.test(d.resolvedScope) && d.resolvedOptional !== "true").map((d) => d.resolvedName)), left = new Set(own.map((d) => d.resolvedName).filter((n) => !kept.has(n)));
    needs[0] = needs[0]!.filter((i) => !left.has(nodes[i]!.name));
  } catch (e) { if (!(e instanceof NotFound)) throw e; }
  await cacheSet(key, { nodes, needs });
  return { nodes, needs };
}

const fits = (pattern: string, name: string) => { const [g, a] = pattern.split(":"), [group, artifact] = name.split(":"); return (g === "*" || g === group) && (a === "*" || a === artifact); };
interface Root { name: string; version: string; dev: boolean }
export interface Brings { list: { name: string; version: string; via: string[]; dev: boolean }[]; missed: string[]; reason?: string }
/** What these packages pull in together. As in Maven, the version closest to the project wins, unless the project or its parent sets one. */
export async function mavenAlong(roots: Root[], managed = new Map<string, string>(), excluded = new Map<string, string[]>(), never = new Map<string, string[]>()): Promise<Brings> {
  const missed = new Set<string>(); let reason: string | undefined;
  const graphs = new Map<string, Promise<Graph | undefined>>();
  const load = (name: string, version: string, root: string) => {
    const id = `${name}@${version}`;
    if (!graphs.has(id)) graphs.set(id, graphOf(name, version).catch((e: Error) => { if (!(e instanceof NotFound)) reason ??= e.message; return undefined; }));
    return graphs.get(id)!.then((g) => { if (!g) missed.add(root); return g; });
  };
  interface Node { name: string; version: string; via: string[]; root: string; /** What this branch may not contain. */ out: string[]; graph?: Graph; at: number }
  const walk = async (from: Root[]) => {
    const chosen = new Map<string, Node>(from.map((r) => [r.name, { name: r.name, version: r.version, via: [], root: r.name, out: [...excluded.get(r.name) ?? [], ...never.get(r.name) ?? []], at: 0 }]));
    for (let layer = [...chosen.values()]; layer.length && chosen.size < 3000;) {
      await mapLimit(layer.filter((n) => !n.graph), 8, async (n) => { n.graph = await load(n.name, n.version, n.root); });
      const next: Node[] = [];
      for (const n of layer) for (const i of n.graph?.needs[n.at] ?? []) {
        const { name, version: asked } = n.graph!.nodes[i]!, version = managed.get(name) ?? asked;
        if (chosen.has(name) || isPrivateName(name) || n.out.some((x) => fits(x, name))) continue;
        // Another version can ask for other packages, so those are then looked up for that version.
        const node: Node = { name, version, via: [...n.via, n.name], root: n.root, out: [...n.out, ...never.get(name) ?? []], ...(version === asked ? { graph: n.graph, at: i } : { at: 0 }) };
        chosen.set(name, node); next.push(node);
      }
      layer = next;
    }
    return chosen;
  };
  const all = await walk(roots), used = roots.some((r) => r.dev) ? await walk(roots.filter((r) => !r.dev)) : all;
  return { list: [...all.values()].filter((n) => n.via.length).map(({ name, version, via }) => ({ name, version, via, dev: !used.has(name) })), missed: [...missed], ...(reason ? { reason } : {}) };
}
