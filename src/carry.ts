import { posix } from "node:path";
import { closing, functionsOf, withoutComments } from "./entrances.ts";

/**
 * Follows visitor input from one JavaScript or Python file into another. Semgrep looks at one function at a time, so this first finds the
 * project's own functions that put a parameter in a command, a query and so on ("carriers"), and then treats a call of those as dangerous.
 */
export interface Carrier { kind: string; name: string; /** Which argument it is, from 0, and what the function calls it. */ at: number; param: string; file: string; owner: string }

const JS = /\.([cm]?[jt]s|[jt]sx)$/i;
export const canCarry = (file: string) => JS.test(file) || /\.py$/i.test(file);
/** Words without which no function can be a carrier. Saves Semgrep from reading files for nothing. */
export const mayCarry = (file: string, text: string) => (JS.test(file) ? /\$where\b|\b(exec\w*|spawn\w*|eval|Function|runIn\w+|Script|query|raw|\w+Raw\w*|unsafe|all|get|run|each|prepare|fetch|got|axios|needle|superagent|request|https?|undici|ky|\w*(File|Stream|readdir|unlink|rm|open)\w*|download)\s*(<[^()]{0,80}>)?\(/ : /\b(system|popen|getoutput|getstatusoutput|create_subprocess_shell|run|call|check_call|check_output|Popen|eval|exec|execute\w*|raw|read_sql\w*|exec_driver_sql|text|RawSQL|get|post|put|patch|delete|head|request|stream|urlopen|urlretrieve|open|send_file|FileResponse|remove|unlink|listdir|rmdir|makedirs|mkdir|rmtree)\s*\(/).test(text);

/** The project's own files that a file loads. */
export function importsOf(file: string, text: string, files: Set<string>, ends: Map<string, string[]>): string[] {
  const out = new Set<string>(), dir = posix.dirname(file);
  const near = (list: string[] | undefined) => {
    // In a repository with several projects, the one that shares most of the path is meant.
    const shared = (f: string) => { const a = f.split("/"), b = file.split("/"); let n = 0; while (n < a.length && a[n] === b[n]) n++; return n; };
    return list?.length ? [...list].sort((a, b) => shared(b) - shared(a) || a.length - b.length)[0] : undefined;
  };
  if (JS.test(file)) {
    for (const m of text.matchAll(/(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(?\s*)["'`]([^"'`\n]{1,300})["'`]/g)) {
      const from = m[1]!, alias = /^(?:[@~]\/|src\/|#)(.+)$/.exec(from)?.[1];
      if (!from.startsWith(".") && !alias) continue;
      const tries = (base: string) => [base, ...[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"].flatMap((e) => [base.replace(/\.[cm]?jsx?$/, "") + e, `${base}/index${e}`])];
      const hit = alias ? tries(alias).map((t) => near(ends.get(posix.basename(t))?.filter((f) => f === t || f.endsWith(`/${t}`)))).find(Boolean) : tries(posix.normalize(posix.join(dir, from))).find((t) => files.has(t));
      if (hit && hit !== file) out.add(hit);
    }
  } else {
    const module = (dots: string, name: string) => {
      const path = name.replaceAll(".", "/");
      if (dots) { const base = posix.normalize(posix.join(dir, "../".repeat(dots.length - 1), path)); return [`${base}.py`, `${base}/__init__.py`].find((f) => files.has(f)); }
      for (const t of [`${path}.py`, `${path}/__init__.py`]) { const hit = near(ends.get(posix.basename(t))?.filter((f) => f === t || f.endsWith(`/${t}`))); if (hit) return hit; }
      return undefined;
    };
    for (const m of text.matchAll(/^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]{0,3000}\)|[^\n]+)/gm)) {
      const own = m[2] ? module(m[1]!, m[2]) : undefined; if (own && own !== file) out.add(own);
      for (const n of m[3]!.replace(/[()]|#[^\n]*/g, " ").split(",")) { const name = /^\s*(\w+)/.exec(n)?.[1], hit = name && module(m[1]!, m[2] ? `${m[2]}.${name}` : name); if (hit && hit !== file) out.add(hit); }
    }
    for (const m of text.matchAll(/^[ \t]*import[ \t]+([\w.]+(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*[\w.]+(?:[ \t]+as[ \t]+\w+)?)*)/gm)) for (const n of m[1]!.split(",")) { const hit = module("", n.trim().split(/\s/)[0]!); if (hit && hit !== file) out.add(hit); }
  }
  return [...out];
}

/** The parameters of a function, cut at the commas between them. */
function parameters(text: string): string[] {
  const arrow = /^[^(=]*=\s*(?:async\s+)?(\w+)\s*=>/.exec(text); if (arrow) return [arrow[1]!];
  const from = text.indexOf("("); if (from < 0) return [];
  const inside = text.slice(from + 1, closing(text, from, 5000) - 1), out: string[] = []; let start = 0;
  for (let i = 0; i < inside.length; i++) { const c = inside[i]!; if ("([{".includes(c)) i = closing(inside, i) - 1; else if (c === '"' || c === "'" || c === "`") { const end = inside.indexOf(c, i + 1); if (end < 0) break; i = end; } else if (c === ",") { out.push(inside.slice(start, i)); start = i + 1; } }
  return [...out, inside.slice(start)].map((p) => p.trim()).filter(Boolean);
}

/** Names that so many objects have that only the right object counts, such as users.find() for a function in users.js. */
const COMMON_NAME = /^(get|find|first|all|value|load|fetch|read|call|invoke|make|create|handle|run|execute|exec|process|query|raw|update|delete|remove|save|search|add|set|list|send|write|open|request|post|put|patch|insert|upsert|select|start|parse|check|init|index|show|store|render|log)(One|Many|All|First|Item|Items|By[A-Z]\w*|_by_\w+|_one|_many|_all)?$/i;
const word = (s: string) => s.replace(/\W/g, "").toLowerCase();
/** Whether the call at this line is about the object that the function belongs to. */
export function rightObject(text: string, line: number, c: Carrier): boolean {
  const before = text.split("\n").slice(Math.max(0, line - 6), line).join("\n"), call = [...before.matchAll(new RegExp(String.raw`(?:([A-Za-z_$][\w$]*)\s*(?:\(\s*\))?\s*[?!]?\.\s*)?(?<![\w$])${c.name}\s*\(`, "g"))].at(-1), object = call?.[1];
  if (!object) return true;
  const made = new RegExp(String.raw`(?<![\w$.])${object.replaceAll("$", "\\$")}\s*(?::[^=\n]{1,80})?=\s*(?:await\s+)?(new\s+)?([A-Z]\w*)\s*\(`).exec(text);
  if (made && c.owner) return made[2] === c.owner;
  if (!COMMON_NAME.test(c.name)) return true;
  const stem = posix.basename(c.file).replace(/\.\w+$/, ""), own = [c.owner, stem === "index" || stem === "__init__" ? posix.basename(posix.dirname(c.file)) : stem, stem.split(".")[0]!].map(word).filter((w) => w.length > 1), o = word(object);
  return own.some((w) => o.includes(w) || (o.length > 3 && w.includes(o) && !/^(service|model|client|repo|repository|controller|manager|database|store)$/.test(o)));
}

/** Turns what Semgrep found (a parameter reaches a dangerous place) into the function it is about. */
export function carriersFrom(file: string, source: string, found: { kind: string; given: string; line: number; col: number }[]): Carrier[] {
  if (!found.length) return [];
  const kind = JS.test(file) ? "js" as const : "py" as const, code = withoutComments(source, kind), list = functionsOf({ file, kind, code }), starts = [0];
  for (let i = code.indexOf("\n"); i >= 0; i = code.indexOf("\n", i + 1)) starts.push(i + 1);
  const out = new Map<string, Carrier>();
  for (const f of found) {
    const at = (starts[f.line - 1] ?? 0) + f.col - 1, given = /^\w+$/.test(f.given) ? new RegExp(String.raw`(?<![\w$.])${f.given}(?![\w$])`) : undefined;
    if (!given) continue;
    // Only the name of the parameter counts, not its type or default value.
    const place = (x: { text: string }) => parameters(x.text).filter((p, i) => kind === "js" || (p !== "*" && p !== "/" && !(i === 0 && /^(self|cls)$/.test(p))))
      .findIndex((p) => given.test(p.startsWith("{") ? p : p.replace(/^(?:@\w+\([^)]*\)\s*)?(?:(?:private|public|protected|readonly)\s+)*/, "").split(/[:=]/)[0]!));
    // The parameter can belong to a function further out than the one in which it is used.
    const fn = list.filter((x) => x.start <= at && at < x.end && !/^\s*class\b/.test(x.text)).sort((a, b) => b.start - a.start).find((x) => place(x) >= 0), n = fn ? place(fn) : -1;
    if (!fn || n > 7 || !/^[A-Za-z_]\w*$/.test(fn.name) || /^(constructor|__\w+__)$/.test(fn.name)) continue;
    out.set(`${f.kind}|${fn.name}|${n}|${fn.owner}`, { kind: f.kind, name: fn.name, at: n, param: f.given, file, owner: fn.owner });
  }
  return [...out.values()].sort((a, b) => (`${a.kind}|${a.name}|${a.at}` < `${b.kind}|${b.name}|${b.at}` ? -1 : 1));
}
