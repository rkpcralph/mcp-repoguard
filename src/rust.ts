import { type Fn, type Source, closing } from "./entrances.ts";
import type { Tools } from "./frameworks.ts";

/** Rust with Actix Web, Axum and Rocket: which addresses there are, which function answers them, and which login checks stand in between. */

/** Blanks comments and tests, and writes lifetimes, single characters and long texts in a way that brackets can be counted. Lines stay where they are. */
export function rustCode(text: string): string {
  let out = "";
  const blank = (s: string) => s.replace(/[^\n]/g, " "), plain = (s: string) => s.replace(/["\\]/g, " ").replace(/\n/g, '"\n"');
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "/" && text[i + 1] === "/") { let end = text.indexOf("\n", i); if (end < 0) end = text.length; out += blank(text.slice(i, end)); i = end - 1; }
    else if (c === "/" && text[i + 1] === "*") {
      // Comments can stand inside each other.
      let end = i + 2;
      for (let depth = 1; depth && end < text.length; end++) { if (text[end] === "/" && text[end + 1] === "*") { depth++; end++; } else if (text[end] === "*" && text[end + 1] === "/") { depth--; end++; } }
      out += blank(text.slice(i, end)); i = end - 1;
    } else if (c === "r" && /["#]/.test(text[i + 1] ?? "") && !/[A-Za-z0-9_]/.test(text[i - 1] === "b" ? "" : text[i - 1] ?? "")) {
      const open = /^r(#{0,20})"/.exec(text.slice(i, i + 25));
      if (!open) { out += c; continue; }
      const from = i + open[0].length, end = text.indexOf(`"${open[1]}`, from), stop = end < 0 ? text.length : end;
      out += `"${plain(text.slice(from, stop))}"`; i = stop + open[1]!.length;
    } else if (c === '"') {
      let end = i + 1;
      while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      out += `"${plain(text.slice(i + 1, end))}"`; i = end;
    } else if (c === "'") {
      const one = /^'(?:\\(?:u\{[0-9a-fA-F_]{1,8}\}|x[0-9a-fA-F]{2}|.)|[^'\\\n]{1,2})'/.exec(text.slice(i, i + 16));
      out += one ? " ".repeat(one[0].length) : " ";
      if (one) i += one[0].length - 1;
    } else out += c;
  }
  for (const m of [...out.matchAll(/#\[cfg\(\s*test\s*\)\]\s*(?:#\[[^\]]{0,200}\]\s*)*(?:pub\s+)?mod\s+\w+\s*\{/g)].reverse()) { const end = closing(out, m.index + m[0].length - 1, 1_000_000); out = out.slice(0, m.index) + blank(out.slice(m.index, end)) + out.slice(end); }
  return out;
}

/** The index after the ">" that closes the "<" at `from`. */
function angle(code: string, from: number): number {
  for (let i = from, depth = 0; i < Math.min(code.length, from + 2000); i++) {
    if (code[i] === "<") depth++; else if (code[i] === ">" && code[i - 1] !== "-" && code[i - 1] !== "=" && !--depth) return i + 1;
  }
  return from;
}
export function rustFns({ file, code }: Source): Fn[] {
  const out: Fn[] = [], marks = new Map<number, number>();
  // Attributes, with the place where the thing below them starts.
  for (let m, re = /#\[/g; (m = re.exec(code));) {
    let end = m.index;
    while (code.startsWith("#[", end)) { end = closing(code, end + 1, 5000); end += /^\s*/.exec(code.slice(end, end + 500))![0].length; }
    marks.set(end, m.index); re.lastIndex = Math.max(end, m.index + 2);
  }
  const owners = [...code.matchAll(/^[ \t]*(?:unsafe[ \t]+)?(?:impl|trait)\b([^{;]{0,500})\{/gm)].map((m) => ({ start: m.index, end: closing(code, m.index + m[0].length - 1, 400_000), name: /(?:\bfor\s+)?(?:\w+::)*(\w+)\s*(?:<[^{]*)?$/.exec(m[1]!.replace(/\bwhere\b[\s\S]*/, "").replace(/^[\s\S]*\bfor\s/, "").trim())?.[1] ?? "" }));
  for (const m of code.matchAll(/(?<![\w])(?:pub(?:\([^)\n]{0,60}\))?\s+)?(?:(?:default|const|async|unsafe|extern(?:\s+"[^"\n]*")?)\s+){0,4}fn\s+(\w+)\s*/g)) {
    let at = m.index + m[0].length;
    if (code[at] === "<") at = angle(code, at);
    at += /^\s*/.exec(code.slice(at, at + 100))![0].length;
    if (code[at] !== "(") continue;
    let body = closing(code, at, 10_000);
    for (const stop = body + 2000; body < Math.min(code.length, stop) && code[body] !== "{" && code[body] !== ";"; body++) if (code[body] === "[" || code[body] === "(") body = closing(code, body, 2000) - 1;
    if (code[body] !== "{") continue;
    const end = closing(code, body, 400_000), from = marks.get(m.index);
    out.push({ name: m[1]!, owner: owners.findLast((o) => o.start < m.index && m.index < o.end)?.name ?? "", start: m.index, end, text: code.slice(m.index, end), file, above: from === undefined ? "" : code.slice(from, m.index) });
  }
  return out;
}

interface Call { name: string; /** Where the name, the bracket and the end are. */ at: number; from: number; end: number }
interface Chain { base: string; at: number; /** The bracket of a base such as scope("/x"). */ from?: number; baseEnd: number; calls: Call[]; end: number }
/** Reads web::scope("/x").wrap(a).service(b) as its start and the calls behind it. */
function chainAt(code: string, at: number, stop = code.length): Chain | undefined {
  const m = /^(?:&(?:mut\s+)?)?((?:\w+::)*\w+)/.exec(code.slice(at, at + 300));
  if (!m) return;
  let end = at + m[0].length, from: number | undefined, base = m[1]!;
  const generic = () => { if (code.startsWith("::<", end)) end = angle(code, end + 2); };
  generic();
  const more = /^::(\w+)/.exec(code.slice(end, end + 100));
  if (more) { base += `::${more[1]}`; end += more[0].length; }
  if (code[end] === "(") { from = end; end = closing(code, end, 400_000); }
  const chain: Chain = { base, at, ...(from === undefined ? {} : { from }), baseEnd: end, calls: [], end };
  while (end < stop && chain.calls.length < 3000) {
    const next = /^\s*\??\s*\.\s*(\w+)/.exec(code.slice(end, end + 500));
    if (!next) break;
    const name = next[1]!, here = end + next[0].length - name.length;
    end += next[0].length; generic();
    if (code[end] !== "(") { if (name === "await") { chain.end = end; continue; } break; }
    const bracket = end; end = closing(code, end, 400_000);
    chain.calls.push({ name, at: here, from: bracket, end }); chain.end = end;
  }
  return chain;
}
/** Where each argument between the brackets at `from` starts and ends. */
function args(code: string, from: number, end: number): [number, number][] {
  const out: [number, number][] = []; let start = from + 1, depth = 0, quote = false;
  const put = (to: number) => { const s = code.slice(start, to), lead = /^\s*/.exec(s)![0].length; if (s.trim()) out.push([start + lead, to]); start = to + 1; };
  for (let i = from + 1; i < end - 1; i++) { const c = code[i]!; if (quote) { if (c === '"') quote = false; } else if (c === '"') quote = true; else if ("([{".includes(c)) depth++; else if (")]}".includes(c)) depth--; else if (c === "," && !depth) put(i); }
  put(end - 1);
  return out;
}

interface Ctx { path: string; login: string[] }
const VERB = /^(get|post|put|patch|delete|head|options|trace|any)(_service)?$/;
const ROUTE = /#\[\s*(?:\w+::)*(get|post|put|patch|delete|head|options|route)\s*\(/g;
/** Parts that stop a visitor who is not logged in, by their usual names. Parts that only remember a session are not in it. */
const LAYER = /^(Require|HttpAuthentication|(Async)?RequireAuthorizationLayer|ValidateRequestHeaderLayer|(login|permission)_required|\w*(Auth|Jwt|JWT|Authentication|Authorization)(Middleware|Layer|Guard|Validator)?)$/;
/** Parameters that only exist for a visitor who is logged in. */
const PERSON = /^(?!Maybe|Opt)(\w*(AuthUser|AuthedUser|CurrentUser|LoggedIn\w*|Authenticated\w*|Authorized\w*|Claims|AdminUser)|Identity|BearerAuth|BasicAuth|AuthBearer|AuthBasic|Admin|RequireAuth\w*|JwtAuth\w*)$/;
const PLAIN = /^(new|default|build|app|run|main|configure|config|guard|auth|\w*route(s|r|rs)?)$/;
const clean = (s: string) => s.replace(/^\/+|\/+$/g, ""), joined = (...p: string[]) => `/${p.map(clean).filter(Boolean).join("/")}`, unique = <T>(l: T[]) => [...new Set(l)];

export function rust({ sources, fnsOf, notes, inPath, names: known, add, knows }: Tools): void {
  const mine = sources.filter((s) => s.kind === "rs");
  if (!mine.length) return;
  const bySource = new Map(mine.map((s) => [s.file, s])), byName = new Map<string, Fn[]>();
  for (const s of mine) for (const f of fnsOf(s)) { const l = byName.get(f.name); if (l) l.push(f); else byName.set(f.name, [f]); }
  const words = (t: string) => t.replace(/"[^"]*"/g, '""').match(/[A-Za-z_]\w*(?!\w|\s*::(?!<))/g) ?? [];
  const names = (t: string) => unique([...known(words(t).join(" ")).filter((n) => !PLAIN.test(n)), ...words(t).filter((w) => LAYER.test(w) && !PLAIN.test(w)), ...(/HttpAuthentication\s*::/.test(t) ? ["HttpAuthentication"] : []), ...(/(ValidateRequestHeader|RequireAuthorization)Layer\s*::/.test(t) ? ["RequireAuthorizationLayer"] : [])]);

  /** The same for what a layer gets, which can be a variable that was made a few lines earlier. */
  const layer = (s: Source, from: number, end: number) => { const t = s.code.slice(from, end); return unique([...names(t), ...words(t).flatMap((w) => { const at = s.code.lastIndexOf(`let ${w} = `, from); return at < 0 || from - at > 20_000 ? [] : names(s.code.slice(at + w.length + 7, Math.min(from, at + 600)).split(";")[0]!); })]); };

  // Parameters of the project itself that look at the login: impl FromRequest for AdminUser.
  const impls = mine.flatMap((s) => [...s.code.matchAll(/\bimpl\b[^{;]{0,300}?\b(?:Optional)?FromRequest(?:Parts)?\b[^{;]{0,200}?\bfor\s+(?:\w+::)*(\w+)[^{;]{0,400}\{/g)].map((m) => ({ type: m[1]!, text: s.code.slice(m.index + m[0].length, closing(s.code, m.index + m[0].length - 1, 50_000)) })));
  const people = new Set<string>();
  for (let step = 0; step < 3; step++) for (const i of impls) if (!/^(Maybe|Opt)/.test(i.type) && (knows(i.text) || (/\bcookies?\(\)|\bCookieJar\b|\bheaders\(\)|\.headers\b/.test(i.text) && /\b(decode|verify|validate)_?\w*(::<[^>]*>)?\(|\bjwt\b/i.test(i.text)) || (step && words(i.text.replace(/::/g, " ")).some((w) => w !== i.type && people.has(w))))) people.add(i.type);
  // An extractor can also be made by a macro of the project: admin_guard!(ManageUsers, ...).
  for (const s of mine) for (const m of s.code.matchAll(/\bmacro_rules!\s*(\w+)\s*\{/g)) {
    const text = s.code.slice(m.index, closing(s.code, m.index + m[0].length - 1, 50_000));
    if (/\bFromRequest(Parts)?\b/.test(text) && (knows(text) || words(text.replace(/::/g, " ")).some((w) => people.has(w)))) for (const x of mine) for (const c of x.code.matchAll(new RegExp(String.raw`\b${m[1]}!\s*[({[]`, "g"))) { const type = /\b[A-Z]\w+/.exec(x.code.slice(c.index + c[0].length, c.index + 1000))?.[0]; if (type) people.add(type); }
  }
  const person = (f: Fn): string[] => {
    const from = f.text.indexOf("(", f.text.search(/\bfn\s/)), list = from < 0 ? [] : args(f.text, from, closing(f.text, from, 10_000)).map(([a, b]) => f.text.slice(a, b));
    return list.flatMap((p) => {
      const type = p.slice(p.search(/:(?!:)/) + 1).trim().replace(/^(?:\w+::)+/, "");
      // Option<User> also lets in a visitor who is not logged in, and State<...> and Json<...> say nothing about who it is.
      if (/^&?\s*(Option|Result|State|Data|Json|Form|Query|Path|Cached|Arc)\b/.test(type)) return [];
      return words(type.replace(/\b(?:\w+::)+/g, "")).filter((w) => people.has(w) || PERSON.test(w)).slice(0, 1).map((w) => `parameter ${w}`);
    });
  };

  const place = (file: string) => file.replace(/\.rs$/, "").replace(/\/(mod|lib|main)$/, "").replace(/\/src(?=\/|$)/g, "").split("/");
  // pub use core::routes as core_routes, also inside { }.
  const aliases = new Map<string, { path: string; s: Source }>();
  for (const s of mine) for (const u of s.code.matchAll(/\buse\s+([^;]{1,5000});/g)) for (const m of u[1]!.matchAll(/((?:\w+::)*)(\w+)\s+as\s+(\w+)/g)) aliases.set(m[3]!, { path: `${m[1] || (/(\w+)::\{[^{}]*$/.exec(u[1]!.slice(0, m.index))?.[1] ?? "self") + "::"}${m[2]}`, s });
  /** The function that a name such as users::show stands for, seen from one file. */
  const find = (path: string, s: Source, fits: (f: Fn) => boolean = () => true, renamed = false): Fn | undefined => {
    const split = path.split("::"), name = split.pop()!;
    let list = (byName.get(name) ?? []).filter(fits);
    if (!list.length) { const a = renamed ? undefined : aliases.get(name); return a && find(a.path, a.s, fits, true); }
    while (split.length && /^(crate|self|super)$/.test(split[0]!)) split.shift();
    if (!split.some((q) => list.some((f) => f.owner === q)) && list.some((f) => !f.owner)) list = list.filter((f) => !f.owner);
    if (!split.length) {
      const here = list.filter((f) => f.file === s.file);
      if (here.length) return here.length === 1 ? here[0] : undefined;
      for (const u of s.code.matchAll(/\buse\s+([^;]{1,5000});/g)) if (new RegExp(String.raw`\b${name}\b`).test(u[1]!)) split.push(...(/^[\w:]+(?=::)/.exec(u[1]!)?.[0].split("::") ?? []), ...(new RegExp(String.raw`(\w+)::${name}\b`).exec(u[1]!)?.slice(1, 2) ?? []));
    }
    if (list.length < 2) return list[0];
    // A name of a folder, file or type. A package called shop_api_routes often stands in the folder api/routes. Then the one that stands closest.
    const said = split.filter((x) => !/^(crate|self|super)$/.test(x)), home = place(s.file), whole = said.join("_");
    const score = (f: Fn) => {
      const where = place(f.file); let best = 0, near = 0;
      said.forEach((q, i) => { if (q === f.owner) best = Math.max(best, 1000); for (let k = 1; k <= where.length; k++) { const end = where.slice(-k).join("_").replaceAll("-", "_"); if (q === end || q.endsWith(`_${end}`)) best = Math.max(best, end.length + i); if (whole === end || whole.endsWith(`_${end}`)) best = Math.max(best, end.length + 100); } });
      while (near < home.length && home[near] === where[near]) near++;
      return [best, said.filter((q) => where.includes(q)).length, near + (f.file === s.file ? 100 : 0)];
    };
    const more = (a: number[], b: number[]) => { const i = a.findIndex((x, k) => x !== b[k]); return i < 0 ? 0 : a[i]! - b[i]!; };
    const all = list.map((f) => ({ f, n: score(f) })).sort((a, b) => more(b.n, a.n));
    return more(all[0]!.n, all[1]!.n) > 0 ? all[0]!.f : undefined;
  };

  interface Marked { verbs: string[]; path: string; login: string[] }
  const marked = new Map<Fn, Marked[]>();
  for (const s of mine) for (const f of fnsOf(s)) for (const m of f.above.matchAll(ROUTE)) {
    const from = m.index + m[0].length - 1, text = f.above.slice(from, closing(f.above, from, 3000)), path = /"([^"]*)"/.exec(text)?.[1];
    if (path === undefined || (path && !path.startsWith("/"))) continue;
    const verbs = m[1] !== "route" ? [m[1]!.toUpperCase()] : unique([...text.matchAll(/\bmethod\s*=\s*"(\w+)"|[(,]\s*(GET|POST|PUT|PATCH|DELETE)\b/g)].map((x) => (x[1] ?? x[2])!.toUpperCase()));
    marked.set(f, [...(marked.get(f) ?? []), { verbs: verbs.length ? verbs : ["ANY"], path: path.split("?")[0]!, login: [...text.matchAll(/\bwrap\s*=\s*"([^"]*)"/g)].flatMap((x) => names(x[1]!)) }]);
  }
  const attributes = (f: Fn) => [...f.above.matchAll(/#\[\s*(?:\w+::)*(\w+)/g)].map((x) => x[1]!).filter((n) => /^(protect|has_\w*(permission|role|authorit)\w*|\w*(login|auth)_?required|require_\w+|authorize\w*)$/.test(n));
  const emit = (s: Source, at: number, verb: string, ctx: Ctx, f?: Fn, inline?: [number, number]) => {
    const source = f ? bySource.get(f.file)! : s;
    add({ source, start: f ? f.start : at, what: `${verb} ${joined(ctx.path)}`, text: f ? f.text : inline ? s.code.slice(...inline) : "", ...(f ? { offset: f.start } : inline ? { offset: inline[0] } : {}), login: unique([...(f ? [...person(f), ...attributes(f)] : []), ...ctx.login]), ids: inPath(ctx.path), changes: /^(POST|PUT|PATCH|DELETE)$/.test(verb) });
  };
  const done = new Set<Fn>();
  const emitMarked = (f: Fn, ctx: Ctx) => { done.add(f); for (const r of marked.get(f)!) for (const v of r.verbs) emit(bySource.get(f.file)!, f.start, v, { path: joined(ctx.path, r.path), login: [...r.login, ...ctx.login] }, f); };
  const handler = (s: Source, [from, end]: [number, number], verb: string, ctx: Ctx) => {
    const text = s.code.slice(from, end).trim();
    if (/^(move\s*)?(async\s*)?(move\s*)?\|/.test(text)) { emit(s, from, verb, ctx, undefined, [from, end]); return; }
    const name = /^(?:\w+::)*\w+/.exec(text)?.[0];
    emit(s, from, verb, ctx, name ? find(name, s) : undefined);
  };
  const last = (path: string) => path.split("::").at(-1)!;
  const layersAfter = (s: Source, c: Chain, i: number) => c.calls.slice(i + 1).filter((x) => /^(route_)?layer$/.test(x.name)).flatMap((x) => layer(s, x.from, x.end));
  const wrapsOf = (s: Source, c: Chain) => c.calls.filter((x) => /^(wrap|wrap_fn)$/.test(x.name)).flatMap((x) => layer(s, x.from, x.end));
  /** get(show).post(save), or web::get().to(show). */
  const methods = (s: Source, [from, end]: [number, number], ctx: Ctx) => {
    const c = chainAt(s.code, from, end);
    if (!c) return;
    const own: Ctx = { path: ctx.path, login: [...wrapsOf(s, c), ...ctx.login] }, inner = c.from === undefined ? [] : args(s.code, c.from, c.baseEnd), to = c.calls.find((x) => x.name === "to");
    const verbs = (t: string) => /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/.exec(t)?.[0] ?? "ANY";
    if (to || last(c.base) === "to") {
      const list = to ? args(s.code, to.from, to.end) : inner, verb = VERB.test(last(c.base)) ? last(c.base).toUpperCase() : verbs(s.code.slice(c.at, c.baseEnd));
      if (list[0]) handler(s, list[0], verb, own);
      return;
    }
    const parts = [{ name: last(c.base), list: inner, i: -1 }, ...c.calls.map((x, i) => ({ name: x.name, list: args(s.code, x.from, x.end), i }))];
    let seen = false;
    for (const { name, list, i } of parts) {
      const verb = VERB.exec(name)?.[1]?.toUpperCase() ?? (name === "on" ? verbs(s.code.slice(...(list[0] ?? [0, 0]))) : undefined), target = name === "on" ? list[1] : list[0];
      if (!verb || !target) continue;
      seen = true; handler(s, target, verb, { path: ctx.path, login: [...layersAfter(s, c, i), ...own.login] });
    }
    // Something else answers here, such as a variable: still an address.
    if (!seen) emit(s, from, "ANY", own);
  };

  const makes = (f: Fn) => /->\s*(?:[\w:]+<)?(?:\w+::)*(Router|Scope|Resource|Rocket|OpenApiRouter|ApiRouter|Route>)/.test(f.text.slice(0, f.text.indexOf("{"))), takes = (f: Fn) => /:\s*&\s*mut\s+(?:\w+::)*ServiceConfig\b/.test(f.text.slice(0, f.text.indexOf("{")));
  const builders = new Set(mine.flatMap(fnsOf).filter((f) => makes(f) || takes(f))), busy = new Set<Fn>(), makers = unique([...builders].filter(makes).map((f) => f.name));
  for (const [name, a] of aliases) if (makers.includes(a.path.split("::").at(-1)!)) makers.push(name);
  let budget = 20_000;
  interface Scope { vars: { name: string; at: number; chain: Chain; used?: boolean }[] }
  const into = (f: Fn | undefined, ctx: Ctx): boolean => {
    if (!f || !builders.has(f) || busy.has(f) || budget-- < 0) return false;
    busy.add(f); done.add(f);
    const from = f.start + f.text.indexOf("(", f.text.search(/\bfn\s/)), param = /(\w+)\s*:\s*&\s*mut\s+(?:\w+::)*ServiceConfig\b/.exec(f.text.slice(0, f.text.indexOf("{")))?.[1];
    region(bySource.get(f.file)!, closing(bySource.get(f.file)!.code, from, 10_000), f.end, ctx, param);
    busy.delete(f);
    return true;
  };
  const START = String.raw`(?:\w+::)*(?:Router|App|OpenApiRouter|ApiRouter)(?:::<[^()]{0,200}?>)?::(?:new|with_openapi)\(|(?:\w+::)*(?:scope|resource)\(\s*"|\brocket::(?:build|custom)\(|\bRocket::(?:build|custom)\(|(?:\w+::)*\w*routes!\s*[\[(]`;
  const listed = (s: Source, text: string, ctx: Ctx) => { for (const n of text.match(/(?:\w+::)*\w+(?!\w|!|::)/g) ?? []) { const f = find(n, s, (f) => marked.has(f)); if (f) emitMarked(f, ctx); } };
  /** Everything that is built in a piece of code: first what is used elsewhere gets a name, then each remaining chain is followed. */
  const region = (s: Source, from: number, end: number, ctx: Ctx, param?: string) => {
    const scope: Scope = { vars: [] }, chains: { chain: Chain; name?: string }[] = [], known = new Set(param ? [param] : []);
    const own = makers;
    for (let at = from; at < end && chains.length < 2000;) {
      const re = new RegExp(String.raw`(?<![\w.:])(?:${START}${own.length ? String.raw`|(?:\w+::)*(?:${own.slice(0, 300).join("|")})\(` : ""}${known.size ? String.raw`|(?:${[...known].join("|")})\s*\.` : ""})`, "g"); re.lastIndex = at;
      const m = re.exec(s.code);
      if (!m || m.index >= end) break;
      // A list of functions on its own, which is returned or put in a variable: routes![show, save]
      if (/!\s*[[(]$/.test(m[0])) { const to = closing(s.code, m.index + m[0].length - 1, 50_000); listed(s, s.code.slice(m.index + m[0].length, to), ctx); at = to; continue; }
      const chain = chainAt(s.code, m.index, end);
      if (!chain) { at = m.index + 1; continue; }
      const name = /(?:\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;{}]{0,200})?|(?<![\w.])(\w+)\s*)=\s*$/.exec(s.code.slice(Math.max(from, m.index - 260), m.index)), word = name?.[1] ?? name?.[2];
      chains.push({ chain, ...(word ? { name: word } : {}) });
      if (word) { known.add(word); scope.vars.push({ name: word, at: m.index, chain }); }
      at = Math.max(chain.end, m.index + 1);
    }
    for (const c of chains) if (!c.name) follow(s, c.chain, ctx, scope, param);
    for (const v of scope.vars.toReversed()) if (!v.used) { v.used = true; follow(s, v.chain, ctx, scope, param); }
  };
  /** An expression that stands for a router: a chain, a variable or a function. */
  const expression = (s: Source, [from, end]: [number, number], ctx: Ctx, scope: Scope, param?: string) => { const c = chainAt(s.code, from, end); if (c) follow(s, c, ctx, scope, param); };
  const follow = (s: Source, c: Chain, ctx: Ctx, scope: Scope, param?: string): void => {
    if (budget-- < 0) return;
    const base = last(c.base), isResource = base === "resource", own: Ctx = { path: ctx.path, login: [...wrapsOf(s, c), ...ctx.login] };
    if (c.from !== undefined && (isResource || base === "scope")) own.path = joined(ctx.path, /"([^"]*)"/.exec(s.code.slice(c.from, c.baseEnd))?.[1] ?? "");
    else if (c.from === undefined && c.base !== param) {
      const v = scope.vars.findLast((v) => v.name === c.base && v.at < c.at);
      if (v) { v.used = true; follow(s, v.chain, { path: own.path, login: [...layersAfter(s, c, -1), ...own.login] }, scope, param); }
    } else if (c.from !== undefined && !/(Router|App)::/.test(c.base)) into(find(c.base, s, (f) => builders.has(f)), { path: own.path, login: [...layersAfter(s, c, -1), ...own.login] });
    c.calls.forEach((x, i) => {
      const list = args(s.code, x.from, x.end), text = (r?: [number, number]) => (r ? s.code.slice(...r) : ""), here: Ctx = { path: own.path, login: [...layersAfter(s, c, i), ...own.login] }, path = (x.name === "mount" ? /"(\/[^"]*)"/ : /^"([^"]*)"/).exec(text(list[0]))?.[1];
      const sub: Ctx = { path: path === undefined ? here.path : joined(here.path, path), login: here.login };
      if (x.name === "route") { const r = list[path === undefined && list.length === 1 ? 0 : 1]; if (r) methods(s, r, path === undefined && list.length > 1 ? { ...sub, path: joined(here.path, text(list[0]).trim().replace(/^&/, "").replace(/^(.*)$/s, "{$1}").slice(0, 60)) } : sub); }
      else if (isResource && x.name === "to" && list[0]) handler(s, list[0], "ANY", here);
      else if (isResource && VERB.test(x.name) && list[0]) handler(s, list[0], x.name.toUpperCase(), here);
      else if ((x.name === "nest" || x.name === "nest_api_service") && list[1]) expression(s, list[1], sub, scope, param);
      else if (x.name === "merge" && list[0]) expression(s, list[0], here, scope, param);
      else if (x.name === "configure" && list[0]) {
        const closure = /^(?:move\s*)?\|\s*(?:mut\s+)?(\w+)[^|]{0,100}\|/.exec(text(list[0]));
        if (closure) inner(s, list[0][0] + closure[0].length, list[0][1], here, closure[1]!); else into(find(/^(?:\w+::)*\w+/.exec(text(list[0]))?.[0] ?? "", s, takes), here);
      } else if (x.name === "service" || x.name === "mount") for (const r of x.name === "mount" ? list.slice(1) : list) {
        const t = text(r);
        // service(show), service((show, save)), mount("/x", routes![show, save])
        if (/^\(|^(?:\w+::)*\w*(routes|services|get_routes\w*)!/.test(t) || /^(?:\w+::)*\w+\s*$/.test(t)) { listed(s, t, sub); if (/\b(scope|resource)\(/.test(t)) inner(s, r[0], r[1], here, ""); }
        else expression(s, r, sub, scope, param);
      }
    });
  };
  /** cfg can be handed on inside a function: users::config(cfg). */
  const inner = (s: Source, from: number, end: number, ctx: Ctx, param: string) => {
    region(s, from, end, ctx, param || undefined);
    if (param) for (const m of s.code.slice(from, end).matchAll(new RegExp(String.raw`((?:\w+::)*\w+)\(\s*(?:&mut\s+)?${param}\b`, "g"))) into(find(m[1]!, s, takes), ctx);
  };

  // First from the places where a server is put together, then whatever was not reached from there.
  const all = mine.flatMap((s) => fnsOf(s).map((f) => ({ s, f })));
  const usesWeb = new Set(mine.filter((s) => /\b(actix_web|axum|rocket|utoipa_axum|aide)\b|\bRouter::new\(|\bServiceConfig\b/.test(s.code)));
  const called = new Set([...builders].filter((f) => mine.some((s) => new RegExp(String.raw`(?<!\bfn\s{1,5})\b${f.name}\b`).test(s.code))));
  const root = ({ s, f }: { s: Source; f: Fn }) => { done.add(f); const at = f.start + Math.max(0, f.text.indexOf("{")), param = takes(f) ? /(\w+)\s*:\s*&\s*mut/.exec(f.text)?.[1] ?? "" : ""; busy.add(f); inner(s, at, f.end, { path: "", login: [] }, param); busy.delete(f); };
  for (const x of all) if (usesWeb.has(x.s) && !builders.has(x.f)) root(x);
  for (const x of all) if (builders.has(x.f) && !called.has(x.f) && !done.has(x.f)) root(x);
  for (const x of all) if (builders.has(x.f) && !done.has(x.f)) root(x);
  for (const f of marked.keys()) if (!done.has(f)) emitMarked(f, { path: "", login: [] });
  if (budget < 0) notes.add("This Rust project has more routes than can be followed, so the list is not complete.");
  const about = (re: RegExp, says: string) => { const at = mine.filter((s) => re.test(s.code)).map((s) => s.file); if (at.length) notes.add(`${at.slice(0, 4).join(", ")} ${says}`); };
  about(/\bwarp::(path|serve|any)\b|\buse\s+(poem|salvo|tide|gotham)\b/, "uses a Rust web framework whose addresses are not listed here. Check their login yourself.");
  about(/\btonic::(transport|service)\b|\bServer::builder\(\)[\s\S]{0,300}?\.add_service\(/, "offers services over gRPC. Those are not in the list, so check their login yourself.");
}
