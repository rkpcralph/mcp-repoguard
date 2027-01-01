import { existsSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { parse as parseToml } from "smol-toml";
import { type Wanted, npmSpec, pySpec } from "./commands.ts";
import { limited, readProjectFile, rel } from "./safe.ts";
import { changedFiles, committedText } from "./secrets.ts";

/** Files in which packages are written down by hand, and the commands that then install them. */
const FILES: Record<string, RegExp> = {
  npm: /^package\.json$/, pip: /^requirements[\w.-]*\.txt$/, maven: /^pom\.xml$/, go: /^go\.mod$/,
  gradle: /^(build\.gradle(\.kts)?|libs\.versions\.toml)$/,
};
export type Tool = keyof typeof FILES;
type Item = Omit<Wanted, "dir">;
const exact = (v?: string) => (v && /^\d[\w.+-]*$/.test(v) ? { version: v } : {});

const between = (s: string, tag: string) => { const out: string[] = []; for (let i = 0; ;) { const a = s.indexOf(`<${tag}>`, i), b = a < 0 ? -1 : s.indexOf(`</${tag}>`, a); if (b < 0) return out; out.push(s.slice(a + tag.length + 2, b)); i = b; } };
export const READ: Record<string, (text: string, file: string) => Item[]> = {
  npm(text) {
    const d = JSON.parse(text);
    return ["dependencies", "devDependencies", "optionalDependencies"].flatMap((k) => Object.entries(d?.[k] ?? {})).flatMap(([name, raw]) => {
      const alias = /^npm:(.+)$/.exec(String(raw)), spec = alias ? npmSpec(alias[1]!) : npmSpec(name), range = String(raw);
      if (!spec) return [];
      if (alias) return [{ ecosystem: "npm", ...spec }];
      return /^[\^~<>=\dvx*|\s.\w+-]*$/i.test(range) && !/^(file|link|git|workspace|https?)/.test(range) ? [{ ecosystem: "npm", ...spec, ...(/^\d+\.\d+\.\d+[\w.+-]*$/.test(range) ? { version: range } : /\d/.test(range) ? { spec: range } : {}) }] : [];
    });
  },
  // A list with its own source of packages holds names that are nobody else's business.
  pip: (text) => (/^\s*(-i|--(extra-)?index-url|--find-links|-f)\b/m.test(text) ? [] : text.split(/\r?\n/)).flatMap((l) => {
    const line = l.replace(/(^|\s)#.*$/, "").split(";")[0]!.replace(/\s--hash.*$|\\$/g, "").trim();
    if (!line || line.startsWith("-") || /[/:]/.test(line)) return [];
    const p = pySpec(line), range = /^[\w.-]+(?:\[[^\]]*\])?\s*([<>~!=].*)$/.exec(line)?.[1];
    return p ? [{ ecosystem: "PyPI", ...p, ...(!p.version && range ? { spec: range } : {}) }] : [];
  }),
  maven(text) {
    const xml = text.replace(/<!--[\s\S]*?-->/g, ""), props = new Map(between(xml, "properties").flatMap((p) => [...p.matchAll(/<([\w.-]{1,200})>([^<]{0,500})<\//g)].map((m): [string, string] => [m[1]!, m[2]!.trim()])));
    // Parts of the same project carry its own group name and are not in any public list.
    const mine = between(xml.replace(/<(parent|dependencies|dependencyManagement|build|profiles|reporting)>[\s\S]*?<\/\1>/g, ""), "groupId")[0]?.trim();
    return ["dependency", "plugin", "parent", "extension"].flatMap((t) => between(xml, t).flatMap((block): Item[] => {
      const own = block.replace(/<(exclusions|dependencies|configuration)>[\s\S]*?<\/\1>/g, ""), of = (k: string) => between(own, k)[0]?.trim().replace(/\$\{([^}]{1,200})\}/g, (all, p) => props.get(p) ?? all);
      const group = of("groupId") ?? (t === "plugin" ? "org.apache.maven.plugins" : ""), name = `${group}:${of("artifactId")}`;
      return /^[\w.-]+:[\w.-]+$/.test(name) && of("artifactId") && group !== mine && group !== "${project.groupId}" ? [{ ecosystem: "Maven", name, ...exact(of("version")) }] : [];
    }));
  },
  gradle(text, file) {
    if (file.endsWith(".toml")) {
      const t: any = parseToml(text), version = (v: any): string | undefined => (typeof v === "string" ? v : v?.ref ? version(t.versions?.[v.ref]) : v?.strictly ?? v?.require ?? v?.prefer);
      return Object.values<any>(t.libraries ?? {}).flatMap((l): Item[] => { const [g, a, v] = typeof l === "string" ? l.split(":") : [...String(l?.module ?? `${l?.group}:${l?.name}`).split(":"), version(l?.version)]; return g && a && g !== "undefined" ? [{ ecosystem: "Maven", name: `${g}:${a}`, ...exact(v) }] : []; });
    }
    const code = text.replace(/\/\*[\s\S]*?\*\/|(^|\s)\/\/[^\n]*/g, "$1");
    return [...code.matchAll(/\b(?:\w{0,40}(?:implementation|api|compile|compileOnly|runtimeOnly|annotationProcessor)|classpath|kapt\w{0,20}|ksp\w{0,20}|developmentOnly)\s{0,9}\(?\s{0,9}(?:(?:platform|enforcedPlatform)\s{0,9}\(\s{0,9})?["']([\w.-]{1,200}):([\w.-]{1,200})(?::([^"':@]{1,100}))?/gi)].map((m) => ({ ecosystem: "Maven", name: `${m[1]}:${m[2]}`, ...exact(m[3]) }));
  },
  go: (text) => [...text.matchAll(/^\s*(?:require\s+)?([\w.~-]+\.[\w.~-]+\/[^\s]+)\s+v(\d[\w.+-]*)[ \t]*$/gm)].filter((m) => !/^(replace|exclude|retract)\s*\([^)]*$/m.test(text.slice(0, m.index))).map((m) => ({ ecosystem: "Go", name: m[1]!, version: m[2]! })),
};

/** Packages that were written into a project file since the last commit. This is how most are added in Java, and how Claude often does it elsewhere. */
export async function newlyWritten(dir: string, tool: Tool): Promise<{ root: string; packages: Wanted[] }> {
  let root = dir; while (!existsSync(join(root, ".git"))) { if (root === dirname(root)) return { root: dir, packages: [] }; root = dirname(root); }
  const files = [...(await changedFiles(root, [], {})).files].filter((f) => FILES[tool]!.test(basename(f)) && !/(^|\/)(node_modules|vendor|target|build)\//.test(rel(root, f))), out: Wanted[] = [];
  for (const f of files.slice(0, 50)) {
    const text = await readProjectFile(f).catch(() => ""), read = (t: string) => { try { return t.trim() ? limited(t.length, () => READ[tool]!(t, f)) : []; } catch { return []; } };
    const id = (p: Item) => `${p.name}|${p.version ?? ""}|${p.spec ?? ""}`, old = new Set(read(await committedText(root, rel(root, f))).map(id));
    out.push(...read(text).filter((p) => !old.has(id(p))).map((p) => ({ ...p, dir: dirname(f), written: true })));
  }
  return { root, packages: out };
}
