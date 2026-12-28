import { relative, sep } from "node:path";
import { parse as parseToml } from "smol-toml";
import { parse as parseYaml } from "yaml";
import { cacheGet, cacheSet, getJson, mapLimit } from "./http.ts";
import { type Gap, walk } from "./lockfiles.ts";
import { limited, plain as oneLine, readProjectFile } from "./safe.ts";

export interface Runtime { product: string; version: string; file: string; shown: string }
interface Release { name: string; codename: string | null; isEol: boolean; eolFrom: string | null; isMaintained: boolean; latest?: { name: string } | null }
export interface RuntimeResult extends Runtime { state: "ended" | "ending" | "supported"; eolFrom?: string; extended: boolean; release: string; supported: string[] }

const IMAGES: Record<string, string> = {
  node: "nodejs", python: "python", golang: "go", php: "php", ruby: "ruby", postgres: "postgresql", mysql: "mysql", mariadb: "mariadb", redis: "redis",
  nginx: "nginx", alpine: "alpine-linux", debian: "debian", ubuntu: "ubuntu", "eclipse-temurin": "eclipse-temurin", mongo: "mongodb", elasticsearch: "elasticsearch",
  rabbitmq: "rabbitmq", amazonlinux: "amazon-linux", httpd: "apache-http-server", traefik: "traefik", tomcat: "tomcat",
};
const TOOLS: Record<string, string> = { nodejs: "nodejs", node: "nodejs", python: "python", golang: "go", go: "go", ruby: "ruby", php: "php", java: "eclipse-temurin", rust: "rust", dotnet: "dotnet", "dotnet-core": "dotnet", bun: "bun", deno: "deno", elixir: "elixir", erlang: "erlang", perl: "perl", kotlin: "kotlin", scala: "scala", julia: "julia", lua: "lua" };
/** Version files that hold nothing but one version. */
const SINGLE: Record<string, string> = { ".nvmrc": "nodejs", ".node-version": "nodejs", ".python-version": "python", ".ruby-version": "ruby", ".php-version": "php", ".java-version": "java", ".go-version": "go", ".perl-version": "perl", ".bun-version": "bun", ".deno-version": "deno" };
/** Who built a Java version decides how long it is supported. */
const JAVA: [RegExp, string][] = [[/corretto|amzn/i, "amazon-corretto"], [/zulu/i, "azul-zulu"], [/oracle/i, "oracle-jdk"]];
const DEBIAN = /(?:^|-)(stretch|buster|bullseye|bookworm|trixie|forky|duke)(?:-|$)/;
const UBUNTU = /(?:^|-)(xenial|bionic|focal|jammy|noble|resolute)(?:-|$)/;

/** Returns what an image reference runs, or why that cannot be told. */
export function readImage(image: string): { items: { product: string; version: string }[]; gap?: string } {
  const clean = image.replace(/@sha256:.*$/, "");
  const m = /^(.*?)(?::([\w.-]+))?$/.exec(clean)!;
  const path = m[1]!.replace(/^(?:docker\.io|index\.docker\.io|mirror\.gcr\.io)\//, "").replace(/^library\//, "");
  const tag = m[2] ?? "latest";
  if (/[${}]/.test(clean)) return { items: [], gap: `image ${image}: name is filled in at build time` };
  const product = /^mcr\.microsoft\.com\/dotnet\/(sdk|aspnet|runtime|runtime-deps)$/.test(path) ? "dotnet" : Object.hasOwn(IMAGES, path) ? IMAGES[path] : undefined;
  if (!product) return { items: [], gap: `image ${clean}: not a known official image` };
  const items: { product: string; version: string }[] = [];
  const version = /^v?(\d+(?:\.\d+)*)/.exec(tag)?.[1] ?? ((product === "debian" ? DEBIAN : product === "ubuntu" ? UBUNTU : undefined)?.exec(tag)?.[1]);
  if (version) items.push({ product, version });
  if (product !== "debian" && product !== "ubuntu") {
    const alpine = /alpine(\d+\.\d+)/.exec(tag)?.[1], deb = DEBIAN.exec(tag)?.[1], ubu = UBUNTU.exec(tag)?.[1];
    if (alpine) items.push({ product: "alpine-linux", version: alpine });
    if (deb) items.push({ product: "debian", version: deb });
    if (ubu) items.push({ product: "ubuntu", version: ubu });
  }
  return { items, ...(version ? {} : { gap: `image ${clean}: no version pinned, so it can change without notice` }) };
}

export function dockerImages(text: string): string[] {
  const args = new Map<string, string>();
  const stages = new Set<string>();
  const images: string[] = [];
  for (const line of text.replace(/\\\r?\n/g, " ").split(/\r?\n/)) {
    const arg = /^[ \t]*ARG[ \t]+(\w+)=["']?([^"'\s]+)/i.exec(line);
    if (arg && !images.length) args.set(arg[1]!, arg[2]!);
    const from = /^[ \t]*FROM[ \t]+(?:--\S+[ \t]+)*(\S+)(?:[ \t]+AS[ \t]+(\S+))?/i.exec(line);
    if (!from) continue;
    const image = expand(from[1]!, args);
    if (image !== "scratch" && !stages.has(image.toLowerCase())) images.push(image);
    if (from[2]) stages.add(from[2].toLowerCase());
  }
  return images;
}

const expand = (s: string, vars = new Map<string, string>()) =>
  s.replace(/\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)/g, (all, a, fallback, b) => vars.get(a ?? b) ?? fallback ?? all);

/** All values stored under a key, anywhere in a YAML document. */
function values(node: unknown, key: string, out: unknown[] = []): unknown[] {
  if (Array.isArray(node)) for (const n of node) values(n, key, out);
  else if (node && typeof node === "object") for (const [k, v] of Object.entries(node)) { if (k === key) out.push(...[v].flat()); values(v, key, out); }
  return out;
}

export async function collectRuntimes(root: string): Promise<{ runtimes: Runtime[]; gaps: Gap[] }> {
  const files: [string, string][] = [];
  const gaps = await walk(root, (path, name) => {
    if (/^(.*\.)?(Dockerfile|Containerfile)(\..+)?$/.test(name) || /^(docker-)?compose.*\.ya?ml$/.test(name) || Object.hasOwn(SINGLE, name) || /^(\.tool-versions|\.sdkmanrc|\.?mise\.toml|rust-toolchain(\.toml)?|go\.mod|global\.json|runtime\.txt)$/.test(name)
      || /\.(cs|fs|vb)proj$/.test(name) || (path.includes(`${sep}.github${sep}workflows${sep}`) && /\.ya?ml$/.test(name))) files.push([path, name]);
  });
  const runtimes: Runtime[] = [];
  for (const [path, name] of files.sort()) {
    const file = relative(root, path);
    const add = (product: string, version: string, shown: string) => runtimes.push({ product, version, file, shown });
    const image = (ref: string) => {
      const r = readImage(ref);
      for (const i of r.items) add(i.product, i.version, `image ${ref}`);
      if (r.gap) gaps.push({ file, reason: r.gap });
    };
    const plain = (product: string, raw: string) => {
      const v = /^v?(\d+(?:\.\d+)*)(\.x)?$/.exec(raw.trim())?.[1];
      if (v) add(product, v, `${product} ${raw.trim()}`);
      else if (raw.trim()) gaps.push({ file, reason: `${product} "${oneLine(raw.trim(), 40)}": ${raw.includes("${{") ? "set elsewhere, not checked" : "not a fixed version"}` });
    };
    const java = (raw: string) => {
      const v = raw.trim(), number = (/(?:^|[-_])(?:1\.(?=[5-8]\b))?(\d+(?:\.\d+)*)/.exec(v) ?? /(\d+(?:\.\d+)*)/.exec(v))?.[1];
      if (number) add(JAVA.find(([re]) => re.test(v))?.[1] ?? "eclipse-temurin", number, `java ${oneLine(v, 40)}`); else plain("java", v);
    };
    // "stable" and the like follow the newest release by themselves.
    const rust = (raw: string) => { const v = raw.trim().replace(/^(\d+(?:\.\d+)*)-.*$/, "$1"); if (v && !/^(stable|beta|nightly)\b/.test(v)) plain("rust", v); };
    const named = (tool: string, v: string) => { if (tool === "java") java(v); else if (tool === "rust") rust(v); else if (Object.hasOwn(TOOLS, tool)) plain(TOOLS[tool]!, tool === "erlang" || tool === "elixir" ? v.replace(/-otp.*$/, "") : v); };
    try {
      const text = await readProjectFile(path);
      // The failsafe schema keeps every scalar a string: otherwise python-version 3.10 turns into 3.1.
      const yaml = () => parseYaml(text, { schema: "failsafe", prettyErrors: false });
      limited(text.length, () => {
      if (/ockerfile|ontainerfile/.test(name)) dockerImages(text).forEach(image);
      else if (/compose/.test(name) && !name.startsWith(".")) for (const s of Object.values<any>(yaml()?.services ?? {})) { if (s?.image && !s.build) image(expand(String(s.image))); }
      else if (name === ".tool-versions") for (const l of text.split("\n")) { const [t, v] = l.trim().split(/\s+/); if (t && v) named(t, v); }
      else if (Object.hasOwn(SINGLE, name)) { const v = (text.split("\n").find((l) => l.trim() && !l.startsWith("#")) ?? "").replace(/^ruby-/, ""); if (SINGLE[name] === "java") java(v); else plain(SINGLE[name]!, v); }
      else if (name === ".sdkmanrc") for (const m of text.matchAll(/^[ \t]*(java|kotlin|scala)[ \t]*=[ \t]*(\S+)/gm)) named(m[1]!, m[2]!);
      else if (/mise\.toml$/.test(name)) for (const [t, v] of Object.entries<any>((parseToml(text) as any).tools ?? {})) for (const one of [v].flat()) { const s = one?.version ?? one; if (typeof s === "string") named(t, s); }
      else if (name === "rust-toolchain.toml" || (name === "rust-toolchain" && /^\s*\[toolchain\]/m.test(text))) rust(String((parseToml(text).toolchain as any)?.channel ?? ""));
      else if (name === "rust-toolchain") rust(text);
      // The "go" line is only the lowest version that works; the toolchain line is the one that gets used.
      else if (name === "go.mod") { const v = /^toolchain[ \t]+go(\S+)/m.exec(text)?.[1]; if (v) plain("go", v); }
      else if (name === "global.json") { const v = JSON.parse(text.replace(/^\s*\/\/.*$/gm, "")).sdk?.version; if (typeof v === "string") plain("dotnet", v); }
      else if (name === "runtime.txt") { const v = /^python-(\S+)/.exec(text)?.[1]; if (v) plain("python", v); }
      else if (name.endsWith("proj")) for (const m of text.matchAll(/<TargetFrameworks?>([^<]+)</g)) for (const t of m[1]!.split(";")) { const v = /^net(?:coreapp)?(\d+\.\d+)/.exec(t.trim())?.[1]; if (v) add("dotnet", v, t.trim()); }
      else {
        const doc = yaml();
        for (const [key, product] of [["node-version", "nodejs"], ["python-version", "python"], ["go-version", "go"], ["ruby-version", "ruby"], ["php-version", "php"], ["dotnet-version", "dotnet"], ["java-version", "java"], ["bun-version", "bun"], ["deno-version", "deno"], ["elixir-version", "elixir"], ["otp-version", "erlang"]] as const)
          for (const job of Object.values<any>(doc?.jobs ?? { all: doc })) for (const v of values(job, key)) if (typeof v === "string") for (const one of v.split("\n")) {
            // A version can come from the job's own list of variants.
            const from = /^\s*\$\{\{\s*matrix\.([\w-]+)\s*\}\}\s*$/.exec(one)?.[1];
            const listed = from ? [...[job?.strategy?.matrix?.[from] ?? []].flat(), ...[job?.strategy?.matrix?.include ?? []].flat().map((x: any) => x?.[from])].filter((x) => typeof x === "string") : [];
            for (const x of listed.length ? listed as string[] : [one]) if (product === "java" && /^\s*[\w.+-]*\d/.test(x)) java(x); else plain(product, x);
          }
      }
      });
    } catch (e) {
      const why = (e as Error).message;
      gaps.push({ file, reason: `could not be read (${(e as NodeJS.ErrnoException).code ?? (/^is /.test(why) ? why : "not valid")})` });
    }
  }
  return { runtimes, gaps };
}

async function releases(product: string): Promise<Release[]> {
  const hit = await cacheGet<Release[]>(`eol:${product}`);
  if (hit && hit.ageMs < 24 * 3_600_000) return hit.value;
  const list = (await getJson(`https://endoflife.date/api/v1/products/${product}/`)).result?.releases;
  if (!Array.isArray(list) || !list.length) throw new Error("endoflife.date: unexpected answer");
  await cacheSet(`eol:${product}`, list);
  return list;
}

export function matchRelease(list: Release[], version: string): Release | undefined {
  if (!/^\d/.test(version)) return list.find((r) => r.codename?.toLowerCase().split(" ")[0] === version.toLowerCase());
  const parts = version.split(".");
  for (let n = parts.length; n > 0; n--) {
    const hit = list.find((r) => r.name === parts.slice(0, n).join("."));
    if (hit) return hit;
  }
  return undefined;
}

export async function checkRuntimes(runtimes: Runtime[], gaps: Gap[]): Promise<RuntimeResult[]> {
  const products = [...new Set(runtimes.map((r) => r.product))];
  const data = new Map<string, Release[]>();
  await mapLimit(products, 6, async (p) => { data.set(p, await releases(p)); });
  const out: RuntimeResult[] = [];
  for (const r of runtimes) {
    const list = data.get(r.product)!;
    const hit = matchRelease(list, r.version);
    if (!hit) {
      gaps.push({ file: r.file, reason: `${r.shown}: ${list.some((x) => x.name.startsWith(`${r.version}.`)) ? "follows the newest release, no exact version to check" : "version not in the end-of-life data"}` });
      continue;
    }
    if (out.some((o) => o.file === r.file && o.product === r.product && o.release === hit.name)) continue;
    const days = hit.eolFrom ? (Date.parse(hit.eolFrom) - Date.now()) / 86_400_000 : Infinity;
    out.push({
      ...r, release: hit.name, state: hit.isEol || days <= 0 ? "ended" : days < 180 ? "ending" : "supported", extended: hit.isEol && hit.isMaintained,
      ...(hit.eolFrom ? { eolFrom: hit.eolFrom } : {}), supported: list.filter((x) => !x.isEol).map((x) => x.name).slice(0, 4),
    });
  }
  const order = { ended: 0, ending: 1, supported: 2 };
  return out.sort((a, b) => order[a.state] - order[b.state]);
}
