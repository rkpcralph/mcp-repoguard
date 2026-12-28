import { lstat, readdir } from "node:fs/promises";
import { linkTarget, limited, readProjectFile } from "./safe.ts";
import { extname, join, relative } from "node:path";
import { mapLimit } from "./http.ts";
import { pyName, walk } from "./lockfiles.ts";

type Lang = "npm" | "PyPI" | "Go" | "crates.io" | "RubyGems" | "Packagist";
const LANG: Record<string, Lang> = {
  ".js": "npm", ".mjs": "npm", ".cjs": "npm", ".jsx": "npm", ".ts": "npm", ".mts": "npm", ".cts": "npm", ".tsx": "npm", ".vue": "npm", ".svelte": "npm", ".astro": "npm",
  ".py": "PyPI", ".go": "Go", ".rs": "crates.io", ".rb": "RubyGems", ".php": "Packagist", ".phtml": "Packagist", ".inc": "Packagist",
};
/** Python packages whose import name differs from the package name, for projects without a virtual environment to look it up in. */
const PY_IMPORT: Record<string, string> = {
  pyyaml: "yaml", pillow: "PIL", beautifulsoup4: "bs4", "scikit-learn": "sklearn", "opencv-python": "cv2", "python-dateutil": "dateutil", pyjwt: "jwt",
  "python-jose": "jose", gitpython: "git", "python-dotenv": "dotenv", djangorestframework: "rest_framework", pycryptodome: "Crypto", pyopenssl: "OpenSSL",
  "psycopg2-binary": "psycopg2", mysqlclient: "MySQLdb", "python-multipart": "multipart", protobuf: "google.protobuf", attrs: "attr",
};
const IMPORTS: Record<Lang, RegExp> = {
  npm: /(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*["'`]([^"'`\n]+)["'`]/g,
  PyPI: /^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import\b[ \t(]*([\w, \t]*)|import[ \t]+([\w., \t]+))/gm,
  Go: /"([\w-]+(?:\.[\w-]+)+\/[^"\s]+)"/g,
  "crates.io": /\b([A-Za-z_]\w*)::/g,
  Packagist: /(?<![\w\\$])\\?([A-Za-z_]\w*(?:\\[A-Za-z_]\w*)+)/g,
  RubyGems: /^[ \t]*require[ \t]+["']([^"'\n]+)["']/gm,
};

function matches(lang: Lang, pkg: string, module: string, namespaces: string[] = []): boolean {
  switch (lang) {
    case "npm": case "Go": return module === pkg || module.startsWith(`${pkg}/`);
    case "PyPI": {
      if (namespaces.some((n) => module === n || module.startsWith(`${n}.`))) return true;
      const key = pkg.toLowerCase().replace(/[-_.]+/g, "-");
      const name = PY_IMPORT[key] ?? key.replace(/-/g, "_");
      const m = PY_IMPORT[key] ? module : module.toLowerCase();
      return m === name || m.startsWith(`${name}.`);
    }
    case "Packagist": return namespaces.some((n) => `${module}\\`.startsWith(n.replace(/[\\_]*$/, "\\")));
    case "crates.io": return module === pkg.replace(/-/g, "_");
    case "RubyGems": return [pkg, pkg.replace(/-/g, "/")].some((n) => module === n || module.startsWith(`${n}/`));
  }
}

/** Asks a virtual environment under which names its packages are imported. */
async function importNames(root: string, venv: string, wanted: Set<string>): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>();
  if ((await linkTarget(root, venv)).state !== "inside") return out;
  const list = (dir: string) => readdir(dir).catch(() => [] as string[]);
  const sites = [...(await list(join(venv, "lib"))).filter((l) => l.startsWith("python")).map((l) => join(venv, "lib", l, "site-packages")), join(venv, "Lib", "site-packages")];
  for (const site of sites) for (const info of await list(site)) {
    const name = pyName(/^(.+?)-[^-]+\.dist-info$/.exec(info)?.[1] ?? "");
    if (!wanted.has(name) || out.has(name)) continue;
    const record = await readProjectFile(join(site, info, "RECORD"), 8 * 1024 * 1024).catch(() => "");
    const folders = new Set<string>(), found = new Set<string>();
    for (const line of record.split("\n")) {
      const folder = /^((?:[A-Za-z_]\w*\/)+)__init__\.py,/.exec(line)?.[1];
      if (folder) folders.add(folder);
      const single = /^([A-Za-z_]\w*)(?:\.py|\.[\w-]+\.(?:so|pyd)),/.exec(line)?.[1];
      if (single) found.add(single);
    }
    // Only the outermost packages count. For shared names such as google/cloud/storage that is the full path, because google itself belongs to nobody.
    for (const f of folders) { const parts = f.split("/").slice(0, -1); if (!parts.some((_, i) => i > 0 && folders.has(`${parts.slice(0, i).join("/")}/`))) found.add(parts.join(".")); }
    if (!found.size) for (const l of (await readProjectFile(join(site, info, "top_level.txt")).catch(() => "")).split(/\r?\n/)) if (/^[A-Za-z_]\w*$/.test(l)) found.add(l);
    out.set(name, [...found].filter((n) => !/^(tests?|docs?|examples?|scripts|benchmarks?)$/.test(n)));
  }
  return out;
}

export interface Usage { supported: boolean; places: string[]; total: number }

/** Finds where the project's own code imports these packages. */
export async function findUsage(root: string, pkgs: { ecosystem: string; name: string; namespaces?: string[] }[], venvs: string[] = []): Promise<{ usage: Map<string, Usage>; skipped: number }> {
  const usage = new Map<string, Usage>();
  const wanted = new Map<Lang, string[]>();
  const langs = new Set<string>(Object.values(LANG));
  const spaces = new Map(pkgs.map((p) => [p.name, p.namespaces]));
  for (const { ecosystem, name, namespaces } of pkgs) {
    const key = `${ecosystem}|${name}`;
    if (usage.has(key)) continue;
    usage.set(key, { supported: langs.has(ecosystem) && (ecosystem !== "Packagist" || !!namespaces), places: [], total: 0 });
    if (langs.has(ecosystem)) wanted.set(ecosystem as Lang, [...(wanted.get(ecosystem as Lang) ?? []), name]);
  }
  const python = new Set((wanted.get("PyPI") ?? []).map(pyName));
  if (python.size) for (const venv of venvs) for (const [name, modules] of await importNames(root, venv, python))
    for (const p of wanted.get("PyPI")!) if (pyName(p) === name && !spaces.get(p)?.length) spaces.set(p, modules);
  const files: string[] = [];
  let skipped = 0;
  if (wanted.size) await walk(root, (path) => {
    const lang = LANG[extname(path)];
    if (!lang || !wanted.has(lang)) return;
    if (files.length < 20_000) files.push(path); else skipped++;
  });
  files.sort();
  const hits = await mapLimit(files, 16, async (path) => {
    const lang = LANG[extname(path)]!;
    const found = new Map<string, number>();
    try {
      if ((await lstat(path)).size > 1024 * 1024) { skipped++; return found; }
      const text = await readProjectFile(path);
      limited(text.length, () => { for (const m of text.matchAll(IMPORTS[lang])) {
        const names = (s = "") => s.split(",").map((x) => x.trim().split(/\s/)[0]!).filter(Boolean);
        const modules = lang !== "PyPI" ? [m[1]!] : m[1] ? [m[1], ...names(m[2]).map((n) => `${m[1]}.${n}`)] : names(m[3]);
        for (const pkg of wanted.get(lang)!) {
          if (found.has(pkg) || !modules.some((mod) => matches(lang, pkg, mod, spaces.get(pkg)))) continue;
          found.set(pkg, text.slice(0, m.index + m[0].length).split("\n").length);
        }
      } });
    } catch { skipped++; }
    return found;
  });
  hits.forEach((found, i) => {
    const lang = LANG[extname(files[i]!)]!;
    for (const [pkg, line] of found) {
      const u = usage.get(`${lang}|${pkg}`)!;
      u.total++;
      if (u.places.length < 5) u.places.push(`${relative(root, files[i]!)}:${line}`);
    }
  });
  return { usage, skipped };
}
