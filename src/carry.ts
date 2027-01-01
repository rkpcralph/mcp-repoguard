import { posix } from "node:path";
import { closing, functionsOf, withoutComments } from "./entrances.ts";

/**
 * Follows visitor input from one JavaScript, Python, PHP, Java, C# or Go file into another. Semgrep looks at one function at a time, so this first finds the
 * project's own functions that put a parameter in a command, a query and so on ("carriers"), and then treats a call of those as dangerous.
 */
export interface Carrier { kind: string; name: string; /** Which argument it is, from 0, and what the function calls it. */ at: number; param: string; file: string; owner: string }

const JS = /\.([cm]?[jt]s|[jt]sx)$/i;
const PHP = /\.(php|phtml|inc)$/i;
export const canCarry = (file: string) => JS.test(file) || /\.py$/i.test(file);
export const isPhp = (file: string) => PHP.test(file);
const TYPED = /\.(java|cs|go)$/i;
export const isTyped = (file: string) => TYPED.test(file);
const typedMay = (text: string) => /\b(execute\w*|query\w*|update|batchUpdate|addBatch|prepare\w*|create\w*Query|exec|sql|resolve|uri|exchange|(get|post|patch)For\w+|headForHeaders|Query\w*|Exec\w*|Prepare\w*|Raw|MustExec|Where|Order|Having|Group|Get\w*|Select|Post\w*|Head|Put\w*|Patch\w*|Delete\w*|Download\w*|Open\w*|Read\w*|Write\w*|Append\w*|Create\w*|Remove\w*|Mkdir\w*|Rename|Copy|Move|ServeFile|SendFile|File|PhysicalFile|Start|Command\w*|NewRequest\w*|ExecuteSql\w*|FromSqlRaw|SqlQuery\w*|UploadString|EnumerateFiles)\s*(<[^()]{0,80}>)?\(|\bnew\s+[\w.]*(ProcessBuilder|ProcessStartInfo|File\w*|\w*Command|\w*DataAdapter|StreamWriter|DirectoryInfo|RandomAccessFile|URL|HttpRequestMessage|PhysicalFileResult)\s*[({]|\b(Paths\.get|Path\.of)\(|\.(CommandText|Arguments|FileName)\s*=/.test(text);
/** The same for PHP: a function with a parameter, and a dangerous place with a variable in it. */
const phpMay = (text: string) => /\bfunction\b[^(){}]{0,100}\([^()]{0,1000}\$/i.test(text) && /["']\s{0,20}(select\b[\s\S]{1,2000}\bfrom|update\b[\s\S]{1,500}\bset|delete\s+from|insert\s+(ignore\s+)?into|replace\s+into)\s|(?:->|::|\b)(?:query|exec|executeQuery|executeStatement|createQuery|multi_query|real_query|get_(?:results|row|var|col)|prepare|raw|\w{1,20}Raw|select|selectOne|statement|unprepared|mysqli_(?:multi_)?query|pg_query|shell_exec|system|passthru|popen|proc_open|eval|write|setBody|setContent|response|Response|file|readfile|file_get_contents|file_put_contents|parse_ini_file|simplexml_load_file|highlight_file|fopen|unlink|copy|rename|mkdir|rmdir|opendir|scandir|glob|gz\w+|readgzfile|zip_open|chmod|chown|chgrp|symlink|link|readlink|tempnam|move_uploaded_file|show_source|opcache_compile_file)\s{0,9}\([^;]{0,1000}\$|\b(?:echo|print|exit|die|include|include_once|require|require_once)\b[^;]{0,1000}\$/i;
/** Words without which no function can be a carrier. Saves Semgrep from reading files for nothing. */
export const mayCarry = (file: string, text: string) => (TYPED.test(file) ? typedMay(text) : PHP.test(file) ? phpMay(text) : (JS.test(file) ? /\$where\b|\b(exec\w*|spawn\w*|eval|Function|runIn\w+|Script|query|raw|\w+Raw\w*|unsafe|all|get|run|each|prepare|fetch|got|axios|needle|superagent|request|https?|undici|ky|\w*(File|Stream|readdir|unlink|rm|open)\w*|download)\s*(<[^()]{0,80}>)?\(/ : /\b(system|popen|getoutput|getstatusoutput|create_subprocess_shell|run|call|check_call|check_output|Popen|eval|exec|execute\w*|raw|read_sql\w*|exec_driver_sql|text|RawSQL|get|post|put|patch|delete|head|request|stream|urlopen|urlretrieve|open|send_file|FileResponse|remove|unlink|listdir|rmdir|makedirs|mkdir|rmtree)\s*\(/).test(text));

const plainFunctions = (text: string) => [...text.matchAll(/(?<![\w$>:\\])function\s+&?\s*(\w+)\s*\(/g)].map((m) => m[1]!.toLowerCase());
/** Where the functions and classes of a PHP project are. Those have one name for the whole project, and are normally loaded without naming the file. */
export function phpNames(texts: Map<string, string>): Map<string, string[]> {
  const out = new Map<string, string[]>(), add = (k: string, f: string) => { const l = out.get(k); if (!l) out.set(k, [f]); else if (!l.includes(f)) l.push(f); };
  for (const [f, text] of texts) {
    // Functions inside a class only count together with their class.
    if (!/^\s*(?:(?:abstract|final|readonly)\s+)*(?:class|trait|interface|enum)\s+\w/m.test(text)) for (const n of plainFunctions(text)) add(`${n}()`, f);
    for (const m of text.matchAll(/^\s*(?:(?:abstract|final|readonly)\s+)*(?:class|trait)\s+(\w+)/gm)) add(m[1]!.toLowerCase(), f);
  }
  return out;
}
/** The project's own PHP files that a file uses, by the names in it. */
export function phpImports(file: string, text: string, names: Map<string, string[]>): string[] {
  const out = new Set<string>(), shared = (f: string) => { const a = f.split("/"), b = file.split("/"); let n = 0; while (n < a.length && a[n] === b[n]) n++; return n; };
  // Many files with the same name are separate programs in one folder: only the closest ones can be meant.
  const near = (list: string[] = []) => { const best = Math.max(...list.map(shared)); const l = list.filter((f) => shared(f) === best); return l.length <= 3 ? l : []; };
  const spaces = new Map([...text.matchAll(/^\s*use\s+\\?([\w\\]+)(?:\s+as\s+(\w+))?\s*;/gm)].map((m) => { const last = m[1]!.split("\\").at(-1)!; return [(m[2] ?? last).toLowerCase(), m[1]!]; }));
  const ofClass = (last: string) => {
    const full = spaces.get(last), real = full ? full.split("\\").at(-1)!.toLowerCase() : last, list = names.get(real) ?? [];
    // "use App\Models\User" belongs to .../Models/User.php, when the folders follow the names.
    const tail = full ? `${full.split("\\").slice(-2).join("/")}.php`.toLowerCase() : "", exact = tail ? list.filter((f) => f.toLowerCase().endsWith(tail)) : [];
    for (const f of near(exact.length ? exact : list)) out.add(f);
  };
  for (const m of text.matchAll(/(?<![\w$\\>])(?:new\s+)?\\?((?:\w+\\)*[A-Za-z_]\w*)\s*(\(|::|\s\$\w)/g)) {
    const last = m[1]!.split("\\").at(-1)!.toLowerCase(), call = m[2] === "(" && !/^new\b/.test(m[0]);
    if (call) { for (const f of near(names.get(`${last}()`))) out.add(f); continue; }
    ofClass(last);
  }
  for (const m of text.matchAll(/\b(?:extends|use|implements)\s+\\?([\w\\]+)/g)) ofClass(m[1]!.split("\\").at(-1)!.toLowerCase());
  out.delete(file);
  return [...out];
}

/** What stands where in a Java, C# or Go project. */
export interface TypedNames { /** Files in which a class is, or for Go a folder. */ files: Map<string, string[]>; /** Folders with Go files, by their last name. */ folders: Map<string, Set<string>>; /** Files with the classes behind an interface or parent. */ behind: Map<string, Set<string>>; /** The interfaces and parents of a class. */ parents: Map<string, Set<string>> }
const put = <K, V>(m: Map<K, Set<V>>, k: K, v: V) => { const s = m.get(k); if (s) s.add(v); else m.set(k, new Set([v])); };
const goBody = (text: string, from: number) => text.slice(from, closing(text, from, 4000));
export function typedNames(texts: Map<string, string>): TypedNames {
  const files = new Map<string, string[]>(), folders = new Map<string, Set<string>>(), behind = new Map<string, Set<string>>(), parents = new Map<string, Set<string>>(), add = (k: string, f: string) => { const l = files.get(k); if (!l) files.set(k, [f]); else if (l.at(-1) !== f) l.push(f); };
  const methods = new Map<string, { type: string; has: Set<string>; files: Set<string> }>(), interfaces: { name: string; file: string; asks: string[] }[] = [];
  for (const [f, text] of texts) {
    if (/\.go$/i.test(f)) {
      const dir = posix.dirname(f); add(dir, f); put(folders, posix.basename(dir), dir);
      for (const m of text.matchAll(/^func[ \t]*\([ \t]*(?:\w+[ \t]+)?\*?(\w+)[^)\n]{0,100}\)[ \t]*(\w+)/gm)) { const k = `${dir}:${m[1]}`, o = methods.get(k) ?? { type: m[1]!, has: new Set<string>(), files: new Set<string>() }; o.has.add(m[2]!); o.files.add(f); methods.set(k, o); }
      for (const m of text.matchAll(/\btype[ \t]+(\w+)[ \t]+interface[ \t]*(?=\{)/g)) { const asks = [...goBody(text, m.index + m[0].length).matchAll(/[{;\n][ \t]*([A-Za-z_]\w*)\(/g)].map((x) => x[1]!); if (asks.length) interfaces.push({ name: m[1]!, file: f, asks }); }
    } else for (const m of text.matchAll(/\b(?:class|interface|record|struct)\s+(\w+)\s*([^{;]{0,600})/g)) {
      add(m[1]!, f);
      const head = m[2]!.replace(/^\([^)]{0,400}\)/, "").replace(/<[^<>]{0,200}>/g, "").replace(/<[^<>]{0,200}>/g, "").replace(/\bwhere\b[\s\S]*/, "");
      for (const p of /\bextends\b|\bimplements\b|^\s*:/.test(head) ? head.match(/\b[A-Z]\w*(?!\w|\.)/g) ?? [] : []) { put(behind, p, f); put(parents, m[1]!, p); }
    }
  }
  // In Go a type does not say which interface it fits: having all the functions is enough.
  const having = new Map<string, { type: string; has: Set<string>; files: Set<string> }[]>();
  for (const o of methods.values()) for (const h of o.has) { const l = having.get(h); if (l) l.push(o); else having.set(h, [o]); }
  for (const i of interfaces.slice(0, 5000)) { const fit = (having.get(i.asks[0]!) ?? []).slice(0, 500).filter((o) => i.asks.every((a) => o.has.has(a))); if (fit.length <= 5) for (const o of fit) { put(parents, o.type, i.name); for (const x of o.files) put(behind, `${i.file}:`, x); } }
  return { files, folders, behind, parents };
}
const sharedPath = (x: string, y: string) => { const a = x.split("/"), b = y.split("/"); let n = 0; while (n < a.length && a[n] === b[n]) n++; return n; };
/** The folder that a Go import stands for: the one that shares most of the end of the address, and then the closest. The project can stand in a folder itself. */
const goFolder = (path: string, names: TypedNames, file: string) => {
  const p = path.split("/").reverse(), same = (d: string) => { const q = d.split("/").reverse(); let n = 0; while (n < q.length && q[n] === p[n]) n++; return n; };
  return [...names.folders.get(p[0]!) ?? []].map((d) => ({ d, n: same(d), near: sharedPath(d, file) })).filter((x) => x.n > 1 || x.n === x.d.split("/").length || x.near > 0).sort((a, b) => b.n - a.n || b.near - a.near)[0]?.d;
};
/** The project's own Java, C# or Go files that a file uses. */
export function typedImports(file: string, text: string, names: TypedNames): string[] {
  const out = new Set<string>();
  if (/\.go$/i.test(file)) {
    for (const f of names.files.get(posix.dirname(file)) ?? []) out.add(f);
    for (const m of text.matchAll(/"([\w.~/-]{1,200})"/g)) if (m[1]!.includes("/")) { const d = goFolder(m[1]!, names, file); if (d) for (const f of names.files.get(d)!) out.add(f); }
    for (const f of [...out, file]) for (const x of names.behind.get(`${f}:`) ?? []) out.add(x);
  } else for (const w of new Set(text.match(/\b[A-Z]\w*/g))) {
    const list = (names.files.get(w) ?? []).filter((f) => posix.extname(f) === posix.extname(file)), best = Math.max(0, ...list.map((f) => sharedPath(f, file))), near = list.filter((f) => sharedPath(f, file) === best);
    if (near.length && near.length <= 3) for (const f of near) out.add(f);
    const more = near.length ? [...names.behind.get(w) ?? []] : []; if (more.length <= 5) for (const f of more) out.add(f);
  }
  out.delete(file);
  return [...out];
}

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

/** Whether the value at this place in the text is the right argument of a call of this function. */
export function isArgument(text: string, line: number, col: number, { name, at }: Carrier): boolean {
  let from = 0; for (let n = 1; n < line; n++) { from = text.indexOf("\n", from) + 1; if (!from) return false; }
  const spot = from + col - 1, start = Math.max(0, spot - 5000), near = text.slice(start, spot);
  for (const m of [...near.matchAll(new RegExp(String.raw`(?<![\w$])${name}\s{0,20}\(`, "gi"))].reverse()) {
    let n = 0, i = start + m.index + m[0].length;
    for (; i < spot; i++) { const c = text[i]!; if ("([{".includes(c)) i = closing(text, i, 5000, true) - 1; else if (")]}".includes(c)) { n = -1; break; } else if (c === '"' || c === "'") { for (i++; i < text.length && text[i] !== c; i++) if (text[i] === "\\") i++; } else if (c === ",") n++; }
    // Past the place itself: it stands inside something within the argument.
    if (n === at) return true;
  }
  return false;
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
export function rightObject(text: string, line: number, c: Carrier, file = ""): boolean {
  if (PHP.test(c.file)) return rightPhp(text, line, c, file);
  const before = text.split("\n").slice(Math.max(0, line - 6), line).join("\n"), call = [...before.matchAll(new RegExp(String.raw`(?:([A-Za-z_$][\w$]*)\s*(?:\(\s*\))?\s*[?!]?\.\s*)?(?<![\w$])${c.name}\s*\(`, "g"))].at(-1), object = call?.[1];
  if (!object) return true;
  const made = new RegExp(String.raw`(?<![\w$.])${object.replaceAll("$", "\\$")}\s*(?::[^=\n]{1,80})?=\s*(?:await\s+)?(new\s+)?([A-Z]\w*)\s*\(`).exec(text);
  if (made && c.owner) return made[2] === c.owner;
  if (!COMMON_NAME.test(c.name)) return true;
  const stem = posix.basename(c.file).replace(/\.\w+$/, ""), own = [c.owner, stem === "index" || stem === "__init__" ? posix.basename(posix.dirname(c.file)) : stem, stem.split(".")[0]!].map(word).filter((w) => w.length > 1), o = word(object);
  return own.some((w) => o.includes(w) || (o.length > 3 && w.includes(o) && !/^(service|model|client|repo|repository|controller|manager|database|store)$/.test(o)));
}

/** The same for Java, C# and Go, where the type of the object is nearly always written down. */
export function rightTyped(text: string, line: number, c: Carrier, file: string, names: TypedNames): boolean {
  const go = /\.go$/i.test(file), before = text.split("\n").slice(Math.max(0, line - 6), line).join("\n");
  const calls = [...before.matchAll(new RegExp(String.raw`(?:([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*[?!]?\.\s*)?(?<!\w)${c.name}\s*\(`, "g"))].filter((m) => !(go ? /\bfunc\s*(\([^()\n]*\)\s*)?$/ : /\b(?!return\b|await\b|else\b|throw\b)\w+[\])>]?\s+$/).test(before.slice(0, m.index)) || !!m[1]), object = calls.at(-1)?.[1];
  if (!calls.length) return false;
  const bare = (t: string) => t.replace(/^I(?=[A-Z])/, "").replace(/(Impl|Interface)$/, "").toLowerCase();
  const related = (t: string) => t === c.owner || !!names.parents.get(c.owner)?.has(t) || !!names.parents.get(t)?.has(c.owner) || bare(t) === bare(c.owner);
  const sameClass = () => file === c.file || new RegExp(String.raw`(?:\bextends\b|:)[^{;]{0,200}\b${c.owner}\b`).test(text);
  if (!object) return go ? !c.owner && posix.dirname(file) === posix.dirname(c.file) : sameClass();
  if (/^(this|base|super)$/.test(object)) return sameClass();
  if (go && !c.owner) { const as = new RegExp(String.raw`^\s*(?:import\s+)?${object}\s+"([^"\n]{1,200})"`, "m").exec(text)?.[1]; return as ? goFolder(as, names, file) === posix.dirname(c.file) : posix.basename(posix.dirname(c.file)) === object || new RegExp(String.raw`^package\s+${object}\b`, "m").test(text) === false && posix.basename(posix.dirname(c.file)).replace(/^go-|-go$/g, "") === object; }
  if (object === c.owner) return true;
  // A function of another class of the project: Hashing.getHash() is not Md5.getHash().
  if (!go && names.files.has(object)) return related(object);
  const types = new Set<string>(), find = (re: string) => { for (const m of text.matchAll(new RegExp(re, "g"))) types.add(m[1]!); };
  if (go) {
    find(String.raw`(?<![\w.])${object}\s+\*?(?:\w+\.)?([A-Za-z]\w*)(?=\s*[,)\n}\x60/])`);
    find(String.raw`(?<![\w.])${object}\s*(?:,\s*\w+\s*)?:?=\s*&?(?:\w+\.)?(?:New)?([A-Z]\w*)\s*[({]`);
  } else {
    find(String.raw`(?<![\w.])(?:\w+\.)*([A-Z]\w*)(?:<[^;(){}]{0,200}>)?\??\s+${object}\s*[;=,){]`);
    find(String.raw`(?<![\w.])${object}\s*=\s*new\s+(?:\w+\.)*([A-Z]\w*)`);
  }
  if (types.size) return [...types].some(related);
  // Somewhere else, such as a field of a type in another file: then the names have to look alike.
  const o = word(object), own = bare(c.owner);
  return !COMMON_NAME.test(c.name) || o.includes(own) || (o.length > 3 && own.includes(o));
}

function rightPhp(text: string, line: number, c: Carrier, file: string): boolean {
  const lines = text.split("\n"), before = lines.slice(Math.max(0, line - 6), line).join("\n"), last = before.lastIndexOf("\n") + 1, own = c.owner.toLowerCase();
  const found = [...before.matchAll(new RegExp(String.raw`(?:(\$\w+(?:\s*\??->\s*\w+)*(?:\(\s*\))?|[\w\\]+(?:\(\s*\))?|\))\s*(\??->|::)\s*)?(?<![\w$])${c.name}\s*\(`, "gi"))].filter((m) => !/\bfunction\s+&?$/.test(before.slice(0, m.index))), here = found.filter((m) => m.index + m[0].length > last);
  // The value can stand a few lines below the name of the function.
  return (here.length ? here : found.slice(-1)).some((m) => {
    const object = m[1], stem = (s: string) => s.split("\\").at(-1)!.toLowerCase();
    // A plain call can only be a plain function.
    if (!m[2]) return !own;
    if (!own) return false;
    if (/^\$this$/i.test(object!) || /^(self|static|parent)$/i.test(object!)) return file === c.file || new RegExp(String.raw`\b(extends|use)\s[^;{]*\b${c.owner}\b`, "i").test(text);
    if (m[2] === "::") { const as = new RegExp(String.raw`\buse\s+[\w\\]*?(\w+)\s+as\s+${stem(object!)}\s*;`, "i").exec(text)?.[1]; return (as ?? stem(object!)).toLowerCase() === own; }
    const name = /(\w+)(?:\(\s*\))?$/.exec(object!)?.[1];
    if (!name) return !COMMON_NAME.test(c.name);
    const made = new RegExp(String.raw`(?:\$|->\s*)${name}\s*=\s*&?\s*new\s+([\w\\]+)`, "i").exec(text)?.[1] ?? new RegExp(String.raw`(?<![\w$>])([A-Z][\w\\]*)\s+&?\$${name}\b`).exec(text)?.[1];
    // An interface or a parent often has a longer or shorter form of the same name.
    if (made) { const t = stem(made); return t === own || (t.length > 4 && own.length > 4 && (t.includes(own) || own.includes(t.replace(/interface$|contract$|^abstract/, "")))); }
    if (!COMMON_NAME.test(c.name)) return true;
    const o = word(name); return o.includes(own) || (o.length > 3 && own.includes(o));
  });
}

/** Turns what Semgrep found (a parameter reaches a dangerous place) into the function it is about. */
export function carriersFrom(file: string, source: string, found: { kind: string; given: string; line: number; col: number }[]): Carrier[] {
  if (!found.length) return [];
  const typed = /\.java$/i.test(file) ? "java" as const : /\.cs$/i.test(file) ? "cs" as const : /\.go$/i.test(file) ? "go" as const : undefined, kind = typed ?? (JS.test(file) ? "js" as const : PHP.test(file) ? "php" as const : "py" as const), code = withoutComments(source, kind), list = functionsOf({ file, kind, code }), starts = [0];
  for (let i = code.indexOf("\n"); i >= 0; i = code.indexOf("\n", i + 1)) starts.push(i + 1);
  const out = new Map<string, Carrier>();
  for (const f of found) {
    const at = (starts[f.line - 1] ?? 0) + f.col - 1, given = (kind === "php" ? /^\$\w+$/ : /^\w+$/).test(f.given) ? new RegExp(String.raw`(?<![\w$.])${f.given.replace("$", "\\$")}(?![\w$])`) : undefined;
    if (!given) continue;
    // Only the name of the parameter counts, not its type or default value.
    // Before the brackets of a Go method stand those of its receiver, and a parameter in Java and C# ends with its name.
    const place = (x: { text: string; name: string }) => typed ? parameters(x.text.slice(Math.max(0, x.text.search(new RegExp(String.raw`\b${x.name}\s*[(<\[]`))))).findIndex((p) => (typed === "go" ? /^\w+/.exec(p)?.[0] : /(\w+)\s*$/.exec(p.split("=")[0]!)?.[1]) === f.given) : parameters(x.text).filter((p, i) => kind !== "py" || (p !== "*" && p !== "/" && !(i === 0 && /^(self|cls)$/.test(p))))
      .findIndex((p) => given.test(p.startsWith("{") ? p : p.replace(/^(?:@\w+\([^)]*\)\s*)?(?:(?:private|public|protected|readonly)\s+)*/, "").split(/[:=]/)[0]!));
    // The parameter can belong to a function further out than the one in which it is used.
    const fn = list.filter((x) => x.start <= at && at < x.end && !/^\s*class\b/.test(x.text)).sort((a, b) => b.start - a.start).find((x) => place(x) >= 0), n = fn ? place(fn) : -1;
    // PHP itself turns these into a number, or refuses anything else.
    if (kind === "php" && fn && /^(?:(?:private|public|protected|readonly)\s+)*\??(int|float|bool)\s/i.test(parameters(fn.text)[n]!)) continue;
    if (!fn || n > 7 || !/^[A-Za-z_]\w*$/.test(fn.name) || /^(constructor|__\w+__)$/.test(fn.name)) continue;
    const owner = typed === "go" ? /^func[ \t]*\([ \t]*(?:\w+[ \t]+)?\*?(\w+)/.exec(fn.text)?.[1] ?? "" : fn.owner;
    if (typed && typed !== "go" && fn.name === owner) continue;
    out.set(`${f.kind}|${fn.name}|${n}|${owner}`, { kind: f.kind, name: fn.name, at: n, param: f.given, file, owner });
  }
  return [...out.values()].sort((a, b) => (`${a.kind}|${a.name}|${a.at}` < `${b.kind}|${b.name}|${b.at}` ? -1 : 1));
}
