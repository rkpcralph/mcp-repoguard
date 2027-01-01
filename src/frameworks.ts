import { posix } from "node:path";
import { type Fn, type Source, closing } from "./entrances.ts";
import { rust, rustFns } from "./rust.ts";

/** Java and Kotlin with Spring or JAX-RS, C# with ASP.NET, Ruby on Rails, Go and Rust. Each part only says which pages it sees and which checks stand around them. */
export type MoreKind = "java" | "cs" | "rb" | "go" | "rs";
export interface Found { source: Source; start: number; what: string; text: string; offset?: number; login: string[]; ids: string[]; changes: boolean }
export interface Tools {
  sources: Source[]; fnsOf: (s: Source) => Fn[]; byName: Map<string, Fn[]>; notes: Set<string>; inPath: (path: string) => string[];
  /** Names in a piece of code that stand for a login check. */ names: (text: string) => string[]; add: (f: Found) => void; /** Whether a piece of Rust looks at who the visitor is. */ knows: (text: string) => boolean;
}

const quoted = (s: string) => [...s.matchAll(/"((?:[^"\\\n]|\\.){0,300})"/g)].map((m) => m[1]!);
const first = (s: string) => quoted(s)[0] ?? "";
const join = (...parts: string[]) => `/${parts.map((p) => p.replace(/^[~/]+|\/+$/g, "")).filter(Boolean).join("/")}`;
const tidy = (s: string, max = 80) => s.replace(/\s+/g, " ").replace(/^\(|\)$/g, "").replace(/"/g, "").trim().slice(0, max);
const unique = (list: string[]) => [...new Set(list)];

interface Mark { name: string; args: string }
/** "@GetMapping("/x")" or "[HttpGet("x"), Authorize]" as a name and what stands between the brackets. */
export function marksIn(text: string, kind: MoreKind): Mark[] {
  const out: Mark[] = [];
  const read = (code: string, re: RegExp) => { for (const m of code.matchAll(re)) { const at = m.index + m[0].length; out.push({ name: m[1]!, args: code[at] === "(" ? code.slice(at, closing(code, at, 3000)) : "" }); } };
  if (kind === "java") read(text, /@(?:[a-z]\w{0,40}\.){0,8}([A-Z]\w{1,60})\s{0,3}/g);
  else for (let i = text.indexOf("["); i >= 0; i = text.indexOf("[", i)) {
    const end = closing(text, i, 3000); let depth = 0, plain = "", at = i + 1;
    // Only the names at the top level: [HttpGet("x"), Authorize(Roles = "a")]
    const block = text.slice(i + 1, end - 1);
    for (let k = 0; k < block.length; k++) { const c = block[k]!; if (c === "(") depth++; else if (c === ")") depth--; plain += depth || c === ")" ? "\0" : c; }
    for (const m of plain.matchAll(/(?:^|,)\s{0,20}(?:\w{1,20}:\s{0,5})?(?:\w{1,60}\.){0,8}(\w{2,60})/g)) { const from = at + m.index + m[0].length, gap = /^\s*/.exec(text.slice(from, from + 20))![0].length; out.push({ name: m[1]!.replace(/Attribute$/, ""), args: text[from + gap] === "(" ? text.slice(from + gap, closing(text, from + gap, 3000)) : "" }); }
    i = end;
  }
  return out;
}
/** Index after the last ; { or } that is not between quotes or brackets, so after the end of whatever came before. */
function afterPrevious(line: string): number {
  let quote = "", depth = 0, at = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quote) { if (c === "\\") i++; else if (c === quote) quote = ""; continue; }
    if (c === '"' || c === "'") quote = c; else if ("([".includes(c)) depth++; else if (")]".includes(c)) depth = Math.max(0, depth - 1); else if (!depth && ";{}".includes(c)) at = i + 1;
  }
  return at;
}
/** What stands right above a class or method: its annotations or attributes, also when they take several lines. Never those of a neighbour. */
export function aboveOf(code: string, at: number): string {
  const start = code.lastIndexOf("\n", at - 1) + 1, before = code.slice(start, at), cut = afterPrevious(before), out = [before.slice(cut)];
  if (cut) return out[0]!;
  for (let end = start - 1, open = 0, n = 0; end > 0 && n < 40; n++) {
    const from = code.lastIndexOf("\n", end - 1) + 1, line = code.slice(from, end), t = line.trim(), bare = t.replace(/"(?:[^"\\]|\\.)*"/g, "");
    open += (bare.match(/[)\]}]/g) ?? []).length - (bare.match(/[([{]/g) ?? []).length;
    if (open < 0 || /[;{}]$/.test(bare) || (t && open === 0 && (!/^[@[]/.test(t) || afterPrevious(t)))) break;
    out.unshift(line); end = from - 1;
  }
  return out.join("\n");
}

interface Class { name: string; start: number; end: number; head: string; above: string; source: Source }
const classesOf = (s: Source): Class[] => [...s.code.matchAll(/\b(?:class|interface|object|record)\s+(\w+)[^{;]{0,500}\{/g)].map((m) => ({ name: m[1]!, start: m.index, end: closing(s.code, m.index + m[0].length - 1, 900_000), head: m[0], above: aboveOf(s.code, m.index), source: s }));
const inside = (classes: Class[], f: Fn) => classes.findLast((c) => c.start < f.start && f.start < c.end);

// ---- Spring and JAX-RS

interface Rule { method?: string; path: RegExp; who: string }
const pathRule = (p: string) => new RegExp(`^${p.split(/(\/\*\*|\*\*|\*|\{[^}]*\})/).map((x) => (x === "/**" ? "(/.*)?" : x === "**" ? ".*" : x === "*" ? "[^/]*" : x.startsWith("{") ? "[^/]+" : x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).join("")}/?$`);
/** The addresses that Spring Security closes in one central place: .requestMatchers("/admin/**").hasRole("ADMIN"). The first that fits counts. */
export function springRules(code: string): { rules: Rule[]; unclear: boolean; chains: number } {
  const rules: Rule[] = []; let unclear = false;
  const who = (name: string, args: string) => (name === "permitAll" || name === "anonymous" ? "" : name === "authenticated" || name === "fullyAuthenticated" ? "login" : `${name} ${tidy(args)}`.trim());
  for (const m of code.matchAll(/\.?\b(requestMatchers|antMatchers|mvcMatchers|anyRequest|authorize)\s*\(/g)) {
    const from = m.index + m[0].length - 1, end = closing(code, from, 5000), args = code.slice(from, end);
    if (m[1] === "authorize") {
      // Kotlin: authorize("/x/**", hasRole("ADMIN")) and authorize(anyRequest, authenticated)
      const last = /,\s*(\w+)\s*(\([^)]{0,200}\))?\s*\)$/.exec(args);
      if (!last) continue;
      const paths = /^\(\s*anyRequest\b/.test(args) ? ["/**"] : quoted(args.slice(0, last.index)).filter((p) => p.startsWith("/"));
      if (!paths.length) unclear = true;
      const method = /HttpMethod\.(\w+)/.exec(args)?.[1];
      for (const p of paths) rules.push({ ...(method ? { method } : {}), path: pathRule(p), who: who(last[1]!, last[2] ?? "") });
      continue;
    }
    const then = /^\s*\.\s*(permitAll|anonymous|authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|hasIpAddress|denyAll|access)\s*(?=\()/.exec(code.slice(end, end + 300));
    if (!then) continue;
    const at = end + then[0].length, given = code.slice(at, closing(code, at, 2000)), method = /HttpMethod\.(\w+)/.exec(args)?.[1];
    const paths = m[1] === "anyRequest" ? ["/**"] : quoted(args).filter((p) => p.startsWith("/"));
    if (!paths.length) { if (method && /^\(\s*HttpMethod\.\w+\s*\)$/.test(args)) paths.push("/**"); else unclear = true; }
    for (const p of paths) rules.push({ ...(method ? { method } : {}), path: pathRule(p), who: who(then[1]!, given) });
  }
  return { rules, unclear, chains: [...code.matchAll(/\bSecurityFilterChain\s+\w+\s*\(|\bfun\s+\w+\s*\([^)]{0,200}\)\s*:\s*SecurityFilterChain|\bvoid\s+configure\s*\(\s*(?:final\s+)?HttpSecurity\b/g)].length };
}

const JAVA_LOGIN = /^(PreAuthorize|PostAuthorize|Secured|RolesAllowed|Authenticated|RequiresRoles|RequiresPermissions|RequiresAuthentication|RequiresUser)$/;
function java({ sources, fnsOf, notes, inPath, names, add }: Tools): void {
  const mine = sources.filter((s) => s.kind === "java"), central = mine.map((s) => ({ s, ...springRules(s.code) })).filter((x) => x.chains);
  const chains = central.reduce((n, x) => n + x.chains, 0), rules = chains === 1 ? central[0]!.rules : [], where = central[0] && posix.basename(central[0].s.file);
  if (chains === 1) notes.add(`${central[0]!.s.file} sets the login for addresses in one place, and the list takes that into account${central[0]!.unclear ? ". Some of its rules could not be read, so compare them yourself" : ""}.`);
  if (chains > 1) notes.add(`${unique(central.map((x) => x.s.file)).slice(0, 4).join(", ")} set the login for addresses in more than one place. The list does not take that into account, so compare it yourself.`);
  const closed = (verb: string, path: string) => { const r = rules.find((r) => (!r.method || r.method === verb || verb === "ANY") && r.path.test(path)); return r?.who ? [`${r.who} in ${where}`] : []; };
  const checks = (marks: Mark[]) => { if (marks.some((m) => m.name === "PermitAll")) return { open: true, login: [] as string[] }; const own = marks.filter((m) => JAVA_LOGIN.test(m.name)); return { open: own.some((m) => /permitAll|isAnonymous/.test(m.args)), login: own.filter((m) => !/permitAll|isAnonymous/.test(m.args)).map((m) => `${m.name} ${tidy(m.args)}`.trim()) }; };
  for (const s of mine) {
    const classes = classesOf(s);
    for (const f of fnsOf(s)) {
      const c = inside(classes, f);
      if (!c) continue;
      const own = marksIn(f.above, "java"), over = marksIn(c.above, "java");
      const spring = own.find((m) => /^(Get|Post|Put|Patch|Delete|Request)Mapping$/.test(m.name)), verbs = own.filter((m) => /^(GET|POST|PUT|PATCH|DELETE)$/.test(m.name));
      if (!spring && !verbs.length) continue;
      // An interface with addresses is often only a client for another program.
      if (over.some((m) => m.name === "FeignClient" || m.name === "HttpExchange" || m.name === "RegisterRestClient")) continue;
      const verb = spring ? (spring.name === "RequestMapping" ? /RequestMethod\.(\w+)/.exec(spring.args)?.[1] ?? "ANY" : spring.name.slice(0, -7).toUpperCase()) : verbs[0]!.name;
      const base = first(over.find((m) => m.name === (spring ? "RequestMapping" : "Path"))?.args ?? ""), path = join(base, first(spring ? spring.args.replace(/\b(produces|consumes|headers|params|name)\s*=\s*(\{[^}]*\}|"[^"]*"|[\w.]+)/g, "") : own.find((m) => m.name === "Path")?.args ?? ""));
      const method = checks(own), all = checks(over), login = method.login.length || method.open ? method.login : all.login;
      const extra = [...own, ...over].filter((m) => !JAVA_LOGIN.test(m.name) && names(m.name).length).map((m) => `@${m.name}`);
      add({ source: s, start: f.start, what: `${verb} ${path}`, text: f.text, offset: f.start, login: unique([...login, ...extra, ...closed(verb, path)]), ids: inPath(path), changes: !/^(GET|ANY)$/.test(verb) });
    }
  }
}

// ---- ASP.NET

function csharp({ sources, fnsOf, byName, notes, inPath, names, add }: Tools): void {
  const mine = sources.filter((s) => s.kind === "cs"), classes = new Map(mine.map((s) => [s, classesOf(s)])), byClass = new Map<string, Class[]>();
  for (const list of classes.values()) for (const c of list) byClass.set(c.name, [...(byClass.get(c.name) ?? []), c]);
  const parents = (c: Class): string[] => (/^[^{]*?\)?\s*:\s*([^{]*)/.exec(c.head.replace(/\([^)]*\)/g, ""))?.[1] ?? "").split(",").map((x) => x.trim().replace(/<.*$/, "").split(".").at(-1)!).filter(Boolean);
  /** A class with everything it is built on, as far as it is in the project. */
  const line = (c: Class) => { const out = [...(/\bpartial\s+$/.test(c.source.code.slice(Math.max(0, c.start - 12), c.start)) ? byClass.get(c.name)! : [c])]; for (let i = 0; i < out.length && i < 12; i++) for (const p of parents(out[i]!)) for (const x of byClass.get(p) ?? []) if (!out.includes(x)) out.push(x); return out; };
  const auth = (marks: Mark[]) => marks.filter((m) => /^Authorize/.test(m.name) || (names(m.name).length && !/AllowAnonymous|Antiforgery/i.test(m.name))).map((m) => `${m.name} ${tidy(m.args)}`.trim());
  const open = (marks: Mark[]) => marks.some((m) => m.name === "AllowAnonymous");
  const wide: string[] = [], pages: string[] = [];
  for (const s of mine) {
    const at = `in ${posix.basename(s.file)}`;
    if (/\bFallbackPolicy\s*=(?!\s*null)|\bSetFallbackPolicy\s*\(/.test(s.code)) { wide.push(`FallbackPolicy ${at}`); notes.add(`${s.file} sets a FallbackPolicy, which closes every page that says nothing else. The list takes that into account.`); }
    if (/\bnew\s+AuthorizeFilter\s*\(|\bFilters\.Add<AuthorizeFilter>/.test(s.code)) wide.push(`AuthorizeFilter ${at}`);
    if (/\bMapControllers\s*\(\s*\)\s*\.\s*RequireAuthorization\s*\(|\bMapControllerRoute\s*\([^;]{0,500}\)\s*\.\s*RequireAuthorization\s*\(/.test(s.code)) wide.push(`RequireAuthorization ${at}`);
    if (/\bMapRazorPages\s*\(\s*\)\s*\.\s*RequireAuthorization\s*\(/.test(s.code)) pages.push(`RequireAuthorization ${at}`);
    if (/\bConventions\s*\.\s*(Authorize|AllowAnonymousTo)(Area)?(Folder|Page)/.test(s.code)) notes.add(`${s.file} also opens or closes Razor Pages by folder or name. Compare that with the list.`);
  }
  for (const s of mine) {
    const own = classes.get(s)!;
    for (const f of fnsOf(s)) {
      const c = inside(own, f);
      if (!c) continue;
      const marks = marksIn(f.above, "cs"), all = line(c), over = all.flatMap((x) => marksIn(x.above, "cs")), sign = /\bpublic\b/.test(f.above.split("\n").at(-1)! + f.text.slice(0, 200).split("(")[0]);
      const say = (what: string, login: string[], ids: string[], changes: boolean) => add({ source: s, start: f.start, what, text: f.text, offset: f.start, login: open(marks) ? [] : unique([...auth(marks), ...(open(over) ? [] : [...auth(over), ...login])]), ids, changes });
      if (all.some((x) => parents(x).includes("PageModel"))) {
        const verb = /^On(Get|Post|Put|Delete)/.exec(f.name)?.[1]?.toUpperCase();
        if (verb) say(`${verb} /${s.file.replace(/^.*?\bPages\//, "").replace(/\.cshtml\.cs$|\.cs$/, "")}${/^On\w+?(Async)?$/.test(f.name) && !/^On(Get|Post|Put|Delete)(Async)?$/.test(f.name) ? `?handler=${f.name.replace(/^On(Get|Post|Put|Delete)|Async$/g, "")}` : ""}`, [...wide, ...pages], [], verb !== "GET");
        continue;
      }
      if (!sign || !(all.some((x) => parents(x).some((p) => /^(Controller|ControllerBase|ODataController|ApiController)$/.test(p))) || over.some((m) => m.name === "ApiController") || /Controller$/.test(c.name)) || marks.some((m) => m.name === "NonAction") || f.name === c.name || /\babstract\b/.test(f.above)) continue;
      const routes = marks.filter((m) => /^Http(Get|Post|Put|Patch|Delete)$/.test(m.name)), named = marks.find((m) => m.name === "Route" || m.name === "AcceptVerbs");
      if (!routes.length && !named && !/\b(IActionResult|ActionResult|IResult|JsonResult|ViewResult|ContentResult|FileResult|RedirectResult|RedirectToActionResult|HttpResponseMessage)\b/.test(f.above.split("\n").at(-1)! + f.text.slice(0, 200).split("(")[0])) continue;
      const controller = c.name.replace(/Controller$/, ""), fill = (p: string) => p.replace(/\[controller\]/gi, controller).replace(/\[action\]/gi, f.name);
      const area = first(over.find((m) => m.name === "Area")?.args ?? ""), prefix = first(over.find((m) => m.name === "Route")?.args ?? "");
      for (const r of routes.length ? routes : [{ name: "HttpGet", args: "" }]) {
        const verb = routes.length ? r.name.slice(4).toUpperCase() : "ANY", mine = first(r.args) || first(named?.args ?? "");
        const path = /^[~/]/.test(mine) ? join(fill(mine)) : prefix || mine ? join(fill(prefix), fill(mine)) : join(area, controller, f.name);
        say(`${verb} ${path}`, wide, inPath(path), verb !== "GET" && verb !== "ANY");
      }
    }
    // app.MapGet("/x/{id}", Handler).RequireAuthorization(), also behind var admin = app.MapGroup("/admin").RequireAuthorization()
    const tail = (from: number) => { let at = from; for (let n = 0; n < 12; n++) { const m = /^\s*\.\s*\w+\s*(?:<[^>()]{0,200}>)?\s*(?=\()/.exec(s.code.slice(at, at + 300)); if (!m) break; at = closing(s.code, at + m[0].length, 5000); } return s.code.slice(from, at); };
    const chain = (t: string) => ({ open: /\.\s*AllowAnonymous\s*\(/.test(t), login: [...t.matchAll(/\.\s*RequireAuthorization\s*(\([^)]{0,200}\))/g)].map((m) => `RequireAuthorization ${tidy(m[1]!)}`.trim()) });
    const groups = new Map<string, { path: string; login: string[] }>();
    for (const m of s.code.matchAll(/\b(\w+)\s*=\s*(\w+)\s*\.\s*MapGroup\s*\(/g)) { const end = closing(s.code, m.index + m[0].length - 1, 2000), up = groups.get(m[2]!), later = [...s.code.matchAll(new RegExp(String.raw`\b${m[1]}\s*\.\s*RequireAuthorization\s*(\([^)]{0,200}\))`, "g"))].map((x) => `RequireAuthorization ${tidy(x[1]!)}`.trim()); groups.set(m[1]!, { path: join(up?.path ?? "", first(s.code.slice(m.index, end))), login: unique([...(up?.login ?? []), ...chain(tail(end)).login, ...later]) }); }
    for (const m of s.code.matchAll(/\b(\w+)\s*\.\s*Map(Get|Post|Put|Patch|Delete)\s*\(\s*(?=")/g)) {
      const from = s.code.indexOf("(", m.index), end = closing(s.code, from, 60_000), args = s.code.slice(from, end), group = groups.get(m[1]!), after = chain(tail(end));
      const last = /,\s*(?:\w+\.)*(\w+)\s*\)$/.exec(args)?.[1], target = last && !/=>/.test(args) ? byName.get(last)?.find((f) => f.file.endsWith(".cs")) : undefined, path = join(group?.path ?? "", first(args)), verb = m[2]!.toUpperCase();
      add({ source: s, start: m.index, what: `${verb} ${path}`, text: args + (target?.text ?? ""), offset: from, login: after.open ? [] : unique([...after.login, ...(group?.login ?? []), ...wide.filter((w) => w.startsWith("FallbackPolicy"))]), ids: inPath(path), changes: verb !== "GET" });
    }
  }
}

// ---- Ruby on Rails

const RAILS_VERB: Record<string, string> = { index: "GET", show: "GET", new: "GET", edit: "GET", create: "POST", update: "PATCH", destroy: "DELETE" };
const RAILS_LOGIN = /^(?!.*_no_(user|login|session)).*?(auth(?!enticity|or\b)|log(ged)?_?in|sign(ed)?_?in|admin|(require|ensure|check|verify)_\w*(user|role|owner|access|permission|member|staff|session)|current_user)/i;
function rails({ sources, fnsOf, notes, add }: Tools): void {
  const mine = sources.filter((s) => s.kind === "rb");
  interface Ctl { name: string; parent: string; source: Source; code: string }
  const all = new Map<string, Ctl>();
  for (const s of mine) for (const m of s.code.matchAll(/^[ \t]*class[ \t]+([\w:]+)[ \t]*<[ \t]*([\w:]+)/gm)) if (/Controller$|::Base$|::API$/.test(m[2]!)) all.set(m[1]!.split("::").at(-1)!, { name: m[1]!, parent: m[2]!.split("::").at(-1)!, source: s, code: s.code });
  /** before_action :login, only: [:edit] as its name and the actions it is for. */
  const list = (t: string, key: string): string[] | undefined => { const m = new RegExp(String.raw`\b${key}:\s*(?:%i\[([^\]]*)\]|\[([^\]]*)\]|:(\w+[!?]?))`).exec(t); return m ? (m[1] ?? m[2] ?? m[3])!.match(/\w+/g) ?? ([] as string[]) : undefined; };
  const steps = (c: Ctl) => [...c.code.matchAll(/^[ \t]*(prepend_before_action|before_action|skip_before_action|allow_unauthenticated_access|load_and_authorize_resource|authorize_resource|http_basic_authenticate_with|include[ \t]+Authentication)\b((?:[^\n]*,[ \t]*\n){0,5}[^\n]*(?:\bdo\b[ \t]*(?:\|[^|\n]*\|)?[ \t]*\n(?:(?![ \t]*end\b)[^\n]*\n){0,20})?)/gm)].map((m) => ({ kind: m[1]!, names: [...m[2]!.replace(/\b(only|except|if|unless):[\s\S]*/, "").matchAll(/:(\w+[!?]?)/g)].map((x) => x[1]!), only: list(m[2]!, "only"), except: list(m[2]!, "except"), some: /\b(if|unless):/.test(m[2]!), block: /\{|\bdo\b/.test(m[2]!) ? m[2]!.replace(/\b(?:only|except):\s*(?:%i)?\[[^\]]*\]/g, "") : "" }));
  const login = (c: Ctl, action: string): string[] => {
    const line: Ctl[] = []; for (let at: Ctl | undefined = c; at && !line.includes(at); at = all.get(at.parent)) line.unshift(at);
    const on = new Map<string, string>();
    for (const x of line) for (const st of steps(x)) {
      if ((st.only && !st.only.includes(action)) || st.except?.includes(action)) continue;
      const from = x === c ? "" : ` in ${posix.basename(x.source.file)}`, maybe = st.some ? " (on a condition)" : "";
      if (st.kind === "skip_before_action") for (const n of st.names) on.delete(n);
      else if (st.kind === "allow_unauthenticated_access") on.delete("Authentication");
      else if (st.kind.startsWith("include")) on.set("Authentication", `Authentication${from}`);
      else if (/before_action$/.test(st.kind)) { for (const n of st.names) if (RAILS_LOGIN.test(n)) on.set(n, `${n}${from}${maybe}`); if (RAILS_LOGIN.test(st.block)) on.set(st.block, `before_action${from}${maybe}`); }
      else on.set(st.kind, `${st.kind}${from}${maybe}`);
    }
    return [...on.values()];
  };
  for (const c of all.values()) {
    if (/^(Application|Base)Controller$/.test(c.name.split("::").at(-1)!) || !/(^|\/)app\/controllers\//.test(c.source.file)) continue;
    const hidden = /^[ \t]*(private|protected)[ \t]*$/m.exec(c.code)?.index ?? Infinity, route = c.source.file.replace(/^.*?app\/controllers\//, "").replace(/_controller\.rb$/, "");
    for (const f of fnsOf(c.source)) if (f.start < hidden && !/^(self|initialize)$/.test(f.name) && !/\bprivate[ \t]+$/.test(c.code.slice(Math.max(0, f.start - 12), f.start))) {
      const verb = RAILS_VERB[f.name] ?? "ANY";
      add({ source: c.source, start: f.start, what: `${verb} /${route}#${f.name}`, text: f.text, offset: f.start, login: login(c, f.name), ids: [], changes: !/^(GET|ANY)$/.test(verb) });
    }
  }
  for (const s of mine) if (/(^|\/)config\/routes\.rb$/.test(s.file) && /\b(authenticate|authenticated|constraints)\b[^\n]*\bdo\b/.test(s.code)) notes.add(`${s.file} also closes addresses with a login or a condition. Compare that with the list.`);
}

// ---- Go

const GO_VERB = /^(get|post|put|patch|delete|any|all|handle|handlefunc)$/i;
/** The parts between the commas at the top level of "(a, b(c, d))". */
function parts(args: string): string[] {
  const out: string[] = []; let depth = 0, quote = "", from = 1;
  for (let i = 1; i < args.length; i++) {
    const c = args[i]!;
    if (quote) { if (c === "\\" && quote !== "`") i++; else if (c === quote) quote = ""; continue; }
    if (c === '"' || c === "'" || c === "`") quote = c; else if ("([{".includes(c)) depth++;
    else if ((c === "," && !depth) || i === args.length - 1) { out.push(args.slice(from, i).trim()); from = i + 1; } else if (")]}".includes(c)) depth--;
  }
  return out;
}
interface State { path: string; login: string[] }
interface GoFile { source: Source; code: string; fns: Fn[]; state: (on: string, at: number, depth: number) => State; expression: (e: string, at: number, depth: number) => State }
function go({ sources, fnsOf, byName, inPath, names: known, add }: Tools): void {
  // AuthMiddleware(false) usually means that a login is used when there is one, but not asked for.
  const names = (t: string) => known(t).filter((n) => !new RegExp(String.raw`\b${n}\s*\(\s*false\s*\)`).test(t));
  const mine = sources.filter((s) => s.kind === "go"), files: GoFile[] = [];
  const calls = new Map<string, { file: GoFile; at: number; args: string[] }[]>();
  for (const s of mine) {
    const { code } = s, fns = fnsOf(s);
    const blocks: [number, number][] = [], stack: number[] = [];
    { let quote = ""; for (let i = 0; i < code.length; i++) { const c = code[i]!; if (quote) { if (c === "\\" && quote !== "`") i++; else if (c === quote || (c === "\n" && quote !== "`")) quote = ""; } else if (c === '"' || c === "'" || c === "`") quote = c; else if (c === "{") stack.push(i); else if (c === "}") { const from = stack.pop(); if (from !== undefined) blocks.push([from, i]); } } }
    /** Whether `other` is inside the block that `at` stands in. */
    const holds = (at: number, other: number) => { const b = blocks.filter(([a, e]) => a < at && at < e).sort((x, y) => y[0] - x[0])[0]; return !b || (b[0] < other && other < b[1]); };
    const call = (m: RegExpMatchArray) => { const from = m.index! + m[0].length - 1; return code.slice(from, closing(code, from, 3000)); };
    const uses = [...code.matchAll(/\b(\w+)\.Use\s*\(/g)].map((m) => ({ at: m.index, on: m[1]!, login: names(call(m)) })).filter((u) => u.login.length);
    // admin := r.Group("/admin", AuthRequired())
    const groups = [...code.matchAll(/\b(\w+)\s*:?=\s*(\w+)\.(?:Group|PathPrefix|With)\s*\(/g)].map((m) => { const args = call(m); return { at: m.index, name: m[1]!, of: m[2]!, path: first(args), login: names(args) }; });
    const file: GoFile = {
      source: s, code, fns,
      state(on, at, depth) {
        const g = groups.findLast((g) => g.name === on && g.at < at && holds(g.at, at)), own = uses.filter((u) => u.on === on && u.at < at && u.at > (g?.at ?? -1) && holds(u.at, at)).flatMap((u) => u.login);
        let up: State = { path: "", login: [] };
        if (g && depth < 6) up = file.state(g.of, g.at, depth + 1);
        else if (!g && depth < 6) {
          // The router is a parameter: func Register(r *gin.RouterGroup), called with v1.Group("/users") somewhere else.
          const f = fns.find((f) => f.start < at && at < f.end), list = f ? parts(f.text.slice(f.text.indexOf("(", f.text.indexOf(f.name)), closing(f.text, f.text.indexOf("(", f.text.indexOf(f.name)), 3000))) : [], n = list.findIndex((p) => new RegExp(String.raw`^${on}\b`).test(p));
          const from = f && n >= 0 && byName.get(f.name)!.length === 1 ? (calls.get(f.name) ?? []).filter((c) => c.args.length === list.length).slice(0, 10).map((c) => c.file.expression(c.args[n]!, c.at, depth + 1)) : [];
          // Called in several places: only what holds for all of them.
          if (from.length) up = { path: from.every((x) => x.path === from[0]!.path) ? from[0]!.path : "", login: from[0]!.login.filter((l) => from.every((x) => x.login.includes(l))) };
        }
        return { path: up.path + (g?.path ?? ""), login: [...up.login, ...(g?.login ?? []), ...own] };
      },
      expression(e, at, depth) {
        const m = /^&?(\w+)(?:\.(?:Group|With)\s*(?=\())?/.exec(e);
        if (!m) return { path: "", login: [] };
        const up = file.state(m[1]!, at, depth), args = e.slice(m[0].length);
        return args.startsWith("(") ? { path: up.path + first(args), login: [...up.login, ...names(args)] } : up;
      },
    };
    files.push(file);
    for (const m of code.matchAll(/(?<!\bfunc[ \t]+(?:\([^)\n]{0,100}\)[ \t]*)?)\b(\w{2,80})\(/g)) if (byName.has(m[1]!)) calls.set(m[1]!, [...(calls.get(m[1]!) ?? []), { file, at: m.index, args: parts(call(m)) }]);
  }
  for (const { source: s, code, state } of files) if (/"(net\/http|github\.com\/(gin-gonic|labstack|go-chi|gorilla|gofiber|julienschmidt)\/[^"]*)"/.test(code)) {
    // r.Route("/admin", func(r chi.Router) { ... })
    const nested = [...code.matchAll(/\b\w+\.Route\s*\(\s*(?=")/g)].map((m) => { const from = code.indexOf("(", m.index); return { from, end: closing(code, from, 400_000), path: first(code.slice(from, from + 300)) }; });
    const wrapped = [...code.matchAll(/\bListenAndServe(?:TLS)?\s*\(|\bHandler\s*:\s*/g)].flatMap((m) => names(code.slice(m.index + m[0].length, m.index + m[0].length + 200).split("\n")[0]!));
    for (const m of code.matchAll(/\b(\w+)((?:\.With\s*\([^\n]{0,200}?\))?)\.(\w+)\s*\(\s*(?=")/g)) {
      if (!GO_VERB.test(m[3]!)) continue;
      const from = code.indexOf("(", m.index + m[1]!.length + m[2]!.length), end = closing(code, from, 60_000), args = code.slice(from, end);
      let path = first(args), verb = /^(any|all|handle|handlefunc)$/i.test(m[3]!) ? "ANY" : m[3]!.toUpperCase();
      const rest = args.slice(args.indexOf('"', args.indexOf('"') + 1) + 1), word = /^([A-Z]+) +(\/.*)?$/.exec(path);
      if (word) { verb = word[1]!; path = word[2] ?? `/{${/^\s*\+\s*([\w.]+)/.exec(rest)?.[1] ?? "?"}}`; }
      if (/^http$/.test(m[1]!) && !/^handle/i.test(m[3]!)) continue;
      const more = rest.replace(/^\s*\+\s*[\w.]+/, "");
      if ((path && !/^[/:*]/.test(path)) || !/^\s*,\s*\S/.test(more) || /^\s*,\s*(nil|")/.test(more) || !/\bfunc\b|\w\s*(\([^()]*\))?\s*,?\s*\)+\s*$/.test(more)) continue;
      const methods = /^\s*\.Methods\s*\(([^)]*)\)/.exec(code.slice(end, end + 200))?.[1];
      if (methods) verb = first(methods) || /Method(\w+)/.exec(methods)?.[1]?.toUpperCase() || verb;
      const inline = more.search(/\bfunc\b/), set = state(m[1]!, m.index, 0), full = join(...nested.filter((n) => n.from < m.index && m.index < n.end).map((n) => n.path), set.path, path), before = inline < 0 ? more : more.slice(0, inline);
      // The handler is the last name that is not itself called: requireLogin(show).
      const target = inline < 0 ? [...before.matchAll(/\b([A-Za-z_]\w*)\b(?!\s*[.(])/g)].toReversed().map((h) => byName.get(h[1]!)?.find((f) => f.file.endsWith(".go"))).find((f) => f && /\b(ResponseWriter|Context|Ctx)\b/.test(f.text.slice(0, 400))) : undefined;
      add({ source: s, start: m.index, what: `${verb} ${full}`, text: (inline < 0 ? "" : more.slice(inline)) + (target?.text ?? ""), ...(inline < 0 ? {} : { offset: from + args.length - more.length + inline }), login: unique([...names(m[2]!), ...names(before).filter((n) => n !== target?.name), ...set.login, ...wrapped]), ids: inPath(full), changes: !/^(GET|HEAD|ANY)$/.test(verb) });
    }
  }
}

export function findMore(t: Tools): void {
  java(t); csharp(t); rails(t); go(t); rust(t);
  // Services such as gRPC have no addresses to list.
  const rpc = t.sources.filter((s) => (s.kind === "go" && /\bpb\w*\.Register\w+Server\(|\w+connect\.New\w+Handler\(|\bgrpc\.NewServer\(/.test(s.code)) || (s.kind === "cs" && /\bMapGrpcService</.test(s.code)) || (s.kind === "java" && /@GrpcService\b|\bextends\s+\w+ImplBase\b/.test(s.code)));
  if (rpc.length) t.notes.add(`${unique(rpc.map((s) => s.file)).slice(0, 4).join(", ")} offers services over gRPC. Those are not in the list, so check their login yourself.`);
}

/** Functions of these languages. Where a body ends follows from its brackets, or in Ruby from its indentation. */
export function moreFunctions({ file, kind, code }: Source): Fn[] {
  if (kind === "rs") return rustFns({ file, kind, code });
  const out: Fn[] = [];
  if (kind === "rb") {
    for (const m of code.matchAll(/^([ \t]*)(?:private[ \t]+)?def[ \t]+((?:self\.)?\w+[!?]?)/gm)) { const re = new RegExp(String.raw`^[ \t]{0,${m[1]!.length}}end\b`, "gm"); re.lastIndex = m.index + m[0].length; const e = re.exec(code), end = e ? e.index + e[0].length : code.length; out.push({ name: m[2]!.replace(/^self\./, ""), owner: "", start: m.index + m[1]!.length, end, text: code.slice(m.index, end), file, above: "" }); }
    return out;
  }
  const re = kind === "go" ? /^func[ \t]+(?:\([^)\n]{0,200}\)[ \t]*)?(\w+)[ \t]*(?:\[[^\]\n]{0,200}\])?\(/gm : /(?<=^[ \t]*|[\])][ \t]+|[{};][ \t]*)(?:[\w@][\w.<>\[\],?@]{0,150}[ \t]+){1,8}?(?:`[^`\n]{1,100}`|(\w+))[ \t]*(?:<[\w, ]{1,60}>)?\(/gm;
  const classes = kind === "go" ? [] : classesOf({ file, kind, code });
  for (const m of code.matchAll(re)) {
    if (!m[1] || /^(if|for|foreach|while|switch|catch|return|new|using|lock|when|synchronized)$/.test(m[1]) || (kind !== "go" && /^\s*(return|new|throw|else|await|case|yield|var|val|assert)\b/.test(m[0]))) continue;
    const after = closing(code, m.index + m[0].length - 1, 8000);
    let body = after;
    if (kind === "go") { const gap = /^\s*(?:\([^)\n]{0,300}\)|[^{\n(]{0,200})?\s*(?=\{)/.exec(code.slice(after, after + 600)); if (!gap) continue; body += gap[0].length; }
    else { const gap = /^[^;{}()=]{0,300}(?:=>?\s*)?/.exec(code.slice(after, after + 320))![0]; body += gap.length; if (code[body] !== "{" && !/=>?\s*$/.test(gap)) { if (!/^\s*(throws[\w\s.,]*)?;/.test(code.slice(after, after + 300)) || !/Mapping|@(GET|POST|PUT|DELETE)\b/.test(aboveOf(code, m.index))) continue; } }
    const end = code[body] === "{" ? closing(code, body, 200_000) : Math.max(body, code.indexOf(kind === "cs" ? ";" : "\n", body));
    out.push({ name: m[1], owner: classes.findLast((c) => c.start < m.index && m.index < c.end)?.name ?? "", start: m.index, end, text: code.slice(m.index, end), file, above: kind === "go" ? "" : aboveOf(code, m.index) });
  }
  return out;
}
