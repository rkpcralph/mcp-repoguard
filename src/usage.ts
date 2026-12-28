import { lstat } from "node:fs/promises";
import { limited, readProjectFile } from "./safe.ts";
import { extname, relative } from "node:path";
import { mapLimit } from "./http.ts";
import { walk } from "./lockfiles.ts";

type Lang = "npm" | "PyPI" | "Go" | "crates.io" | "RubyGems" | "Packagist";
const LANG: Record<string, Lang> = {
  ".js": "npm", ".mjs": "npm", ".cjs": "npm", ".jsx": "npm", ".ts": "npm", ".mts": "npm", ".cts": "npm", ".tsx": "npm", ".vue": "npm", ".svelte": "npm", ".astro": "npm",
  ".py": "PyPI", ".go": "Go", ".rs": "crates.io", ".rb": "RubyGems", ".php": "Packagist", ".phtml": "Packagist", ".inc": "Packagist",
};
/** Python packages whose import name differs from the package name. */
const PY_IMPORT: Record<string, string> = {
  pyyaml: "yaml", pillow: "PIL", beautifulsoup4: "bs4", "scikit-learn": "sklearn", "opencv-python": "cv2", "python-dateutil": "dateutil", pyjwt: "jwt",
  "python-jose": "jose", gitpython: "git", "python-dotenv": "dotenv", djangorestframework: "rest_framework", pycryptodome: "Crypto", pyopenssl: "OpenSSL",
  "psycopg2-binary": "psycopg2", mysqlclient: "MySQLdb", "python-multipart": "multipart", protobuf: "google.protobuf", attrs: "attr",
};
const IMPORTS: Record<Lang, RegExp> = {
  npm: /(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*["'`]([^"'`\n]+)["'`]/g,
  PyPI: /^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import|import[ \t]+([\w., \t]+))/gm,
  Go: /"([\w-]+(?:\.[\w-]+)+\/[^"\s]+)"/g,
  "crates.io": /\b([A-Za-z_]\w*)::/g,
  Packagist: /(?<![\w\\$])\\?([A-Za-z_]\w*(?:\\[A-Za-z_]\w*)+)/g,
  RubyGems: /^[ \t]*require[ \t]+["']([^"'\n]+)["']/gm,
};

function matches(lang: Lang, pkg: string, module: string, namespaces: string[] = []): boolean {
  switch (lang) {
    case "npm": case "Go": return module === pkg || module.startsWith(`${pkg}/`);
    case "PyPI": {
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

export interface Usage { supported: boolean; places: string[]; total: number }

/** Finds where the project's own code imports these packages. */
export async function findUsage(root: string, pkgs: { ecosystem: string; name: string; namespaces?: string[] }[]): Promise<{ usage: Map<string, Usage>; skipped: number }> {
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
        const modules = lang === "PyPI" && m[2] ? m[2].split(",").map((s) => s.trim().split(/\s/)[0]!) : [m[1]!];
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
