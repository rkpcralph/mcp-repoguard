import { posix } from "node:path";
import { mapLimit } from "./http.ts";
import type { Gap } from "./lockfiles.ts";
import { type MoreKind, findMore, moreFunctions } from "./frameworks.ts";
import { rustCode } from "./rust.ts";
import { limited, readProjectFile, rel } from "./safe.ts";
import { nestedRepos, projectFiles } from "./secrets.ts";

/**
 * Lists every way into a web project: pages, addresses and server actions, with the login checks that can be seen for each.
 * Whether the design is right cannot be judged by rules, so this only says where to look. It never says that something is safe.
 */
export interface Entrance { file: string; line: number; what: string; /** It stores, removes or sends something. */ changes: boolean; /** Names of values from the visitor that choose a record. */ ids: string[]; /** Where a login check was seen. */ login: string[]; /** Functions of the project that know who the visitor is, but are not named after a login check. */ maybe: string[]; role: boolean; csrf: boolean; /** Such as a login page, which has to be open. */ open: boolean }
export interface AiCall { file: string; line: number }
export interface Entrances { entrances: Entrance[]; ai: AiCall[]; files: number; included: number; notes: string[]; gaps: Gap[] }

type Kind = "php" | "js" | "py" | MoreKind;
const kindOf = (file: string): Kind | undefined => (/\.php$/i.test(file) ? "php" : /\.([cm]?[jt]s|[jt]sx)$/i.test(file) ? "js" : /\.py$/i.test(file) ? "py" : /\.(java|kt)$/i.test(file) ? "java" : /\.cs$/i.test(file) ? "cs" : /\.rb$/i.test(file) ? "rb" : /\.go$/i.test(file) ? "go" : /\.rs$/i.test(file) ? "rs" : undefined);
const SKIP = /(^|\/)(node_modules|vendor|dist|build|target|benches|bin|obj|\.next|migrations?|database\/(factories|seeders))\/|\.min\.\w+$|\.d\.ts$|\.blade\.php$|\.config\.[cm]?[jt]s$/i;

/** Names that say somebody has to be logged in, or allowed. */
const AUTH_NAME = /^(?!.*(csrf|flash|password_?reset|forgot|_opt(ional)?$))\w*?(log(ged)?_?in_?(required|check)|(require|need|check|ensure|verify|is|must|assert|validate)_?(s_)?(be_?)?\w{0,20}(auth|login|logged|signed|signin|session|admin|user|role|permission|token|jwt|access|member|owner)|authorize\w*|can_\w+|auth(enticate[ds]?|_?required|_?guard|_?middleware|_?check)?$|current_?user|login_?required|permission|protect(ed)?$|is_?granted|deny_?access|requires$|is_?\w{0,20}(moderator|staff)|user_can|logged_?in|(reject|deny|block)_?\w{0,10}(anonymous|guest|unauth\w*)|get_?server_?session|guard$)/i;
/** Code that looks at who the visitor is. */
const KNOWS: Record<Kind, RegExp> = {
  php: /\$_SESSION\s*\[(?!\s*["'](csrf|flash|lang|locale|token|_token|message))|\bAuth::|\bGate::|->user\(\)|HTTP_AUTHORIZATION|PHP_AUTH_USER|\bis_user_logged_in\b|\bcurrent_user_can\b|denyAccessUnlessGranted|->isGranted\(|\bauth\(\)/,
  js: /\breq(uest)?\.(session|user|auth|isAuthenticated)\b|\bgetServerSession\b|\bgetSession\(|\bgetToken\(|\bjwt\.verify\(|\bjwtVerify\(|\bcurrentUser\(|\bauth\(\)|\bctx\.(state\.user|session|user)\b|\bauth\.getUser\(|\bheaders\??\.authorization\b|\bheaders\.get\(["'`]authorization/i,
  py: /\bcurrent_user\b|\brequest\.user\b|\bsession\s*(\[|\.get\()\s*["']|\bjwt\.decode\(|\bg\.user\b|\bget_jwt_identity\b|\brequest\.authorization\b|headers(\.get\(|\[)["']Authorization/i,
  java: /\bSecurityContextHolder\b|@AuthenticationPrincipal\b|\b(?:Principal|Authentication)\s+\w+\s*[,)]|\w+\s*:\s*(?:Principal|Authentication)\b|\b(getUserPrincipal|isUserInRole|getRemoteUser)\(|\bsession\.getAttribute\(/,
  cs: /\bUser\??\.(Identity|FindFirst|FindFirstValue|IsInRole|Claims|HasClaim)\b|\bHttpContext\??\.(User|Session)\b|\b_?([uU]serManager|[sS]ignInManager)\.\w+\(\s*(User|HttpContext\.User)\b|\b_?([cC]urrentUser|[uU]serContext)\w*\./,
  rb: /\bcurrent_(user|admin|account)\b|\bsession\[|\buser_signed_in\?|\bauthorize!?(?=[\s(])|\bpolicy_scope\b|\bCurrent\.(user|session|account)\b/,
  go: /\bContext\(\)\.Value\(|\.(Get|MustGet|Value|Locals)\("(user|claims|uid|auth|session|account)\w*"|\bjwt\.Parse|Header\.Get\("Authorization"|\.BasicAuth\(|\bsession\.(Get|Values)\b/i,
  rs: /\bextensions(_mut)?\(\)\s*\.get::<[^>]{0,80}(User|Claims|Auth|Session|Identity)|\bdecode::<|\bget(_one|_all)?\(\s*&?(?:\w+::)*"?AUTHORIZATION\b|\bsession\s*\.\s*get(::<|\(|_?\w{0,20}(user|account)\w{0,10}\()|\bAuthorization<\s*(\w+::)*(Bearer|Basic)|\bauth(_session)?\.user\b|\b(BearerAuth|BasicAuth)\b|\bget_private\("\w*(user|auth|session)|\bidentity\.id\(|\bcurrent_user\b/i,
};
const ROLE = /["']?\b(role|is_?admin|is_?staff|is_?superuser|permission|can)\b["']?|\bhas(Role|Permission|_role|_perm)|user_can|authorize\(|Gate::|isGranted/i;
const CSRF = /csrf|xsrf|wp_verify_nonce|checkToken|verify_?token/i;
const OPEN = /(^|[/_.-])(log-?in|sign-?in|log-?out|sign-?out|stop|register|sign-?up|forgot|reset|webhooks?|health(z|check)?|ping|callback|status|robots|sitemap|favicon|manifest|contact|privacy|terms)([/_.?)-]|$)/i;
/** Only the end of an address says what it is for: a folder can be called anything. */
const isOpen = (what: string) => OPEN.test(what.replace(/^server action |^page |^\w+ /, "").split("/").filter(Boolean).slice(what.startsWith("page ") ? -1 : -2).join("/"));
const CHANGES: Record<Kind, RegExp> = {
  php: /\b(insert\s+(ignore\s+)?into|update\s+[`"\w]+\s+set|delete\s+from)\b|\b(file_put_contents|unlink|move_uploaded_file|rename|mail|fwrite)\s*\(|REQUEST_METHOD[^;\n]{0,30}["']POST|->(save|delete|update|create|insert|destroy|persist|remove)\(/i,
  js: /\b(insert\s+into|update\s+[`"\w]+\s+set|delete\s+from)\b|\.(save|create|createMany|insert(One|Many)?|update(One|Many)?|delete(One|Many)?|remove|destroy|upsert)\(|\b(writeFile|unlink|rename)(Sync)?\(|\bsendMail\(/i,
  py: /\b(insert\s+into|update\s+[`"\w]+\s+set|delete\s+from)\b|\.(save|create|delete|update|add|commit|bulk_create|insert_one|update_one|delete_one)\(|\bos\.(remove|unlink)\(|\bsend_mail\(/i,
  java: /"\s*(insert\s+into|update\s+\w+\s+set|delete\s+from)\b|\.(save\w*|delete\w*|persist|merge|remove|executeUpdate|update)\(|\bFiles\.(write\w*|delete\w*|move)\(|\bmailSender\.send\(/i,
  cs: /"\s*(insert\s+into|update\s+\w+\s+set|delete\s+from)\b|\bSaveChanges(Async)?\(|\bExecute(NonQuery|SqlRaw|Sql|Delete|Update)(Async)?\(|\bFile\.(Write\w*|Delete|Move|Create)\(|\.(Send|SendMail)(Async)?\(/i,
  rb: /\.(save|create|update|destroy|delete|insert)(_all|_attributes?|_columns?)?!?(?=[\s(.]|$)|\bdeliver_(now|later)\b|\bFile\.(write|delete)\b/m,
  go: /"\s*(insert\s+into|update\s+\w+\s+set|delete\s+from)\b|\.(Save|Create|Delete|Updates?|InsertOne|UpdateOne|DeleteOne)\(|\bos\.(Remove|RemoveAll|WriteFile|Rename|Create)\(|\bsmtp\.SendMail\(/i,
  rs: /"\s*(insert\s+into|update\s+\w+\s+set|delete\s+from)\b|\b(insert_into|diesel::(update|delete))\(|(\.|::)(create|update|delete|save|execute|(insert|update|delete|replace)_(one|many))\(|\bfs::(write|remove_\w+|rename)\(|\bFile::create\(/i,
};
const ID = String.raw`(?:[a-z]\w{0,30}?[_-]?)?(?:id|uid|uuid|ids|key|number|nr|user|username|email|account|order|invoice|file|name|slug|ref|r|k|p)`;
const IDS: Record<Kind, RegExp> = {
  php: new RegExp(String.raw`\$_(?:GET|POST|REQUEST|COOKIE)\s{0,3}\[\s{0,3}["'](${ID})["']|\$request->(?:input|query|get|route|post)\(\s{0,3}["'](${ID})["']`, "gi"),
  js: new RegExp(String.raw`\b(?:params|query|body|searchParams|cookies)\??(?:\.get\(["'\x60]|\.|\[["'])(${ID})\b`, "gi"),
  py: new RegExp(String.raw`\b(?:args|form|GET|POST|json|values|cookies|COOKIES|query_params)(?:\.get\(|\[)["'](${ID})["']`, "g"),
  java: new RegExp(String.raw`@(?:RequestParam|PathVariable|PathParam|QueryParam|CookieValue)\b\s{0,3}(?:\([^)]{0,200}\))?\s{1,9}(?:final\s{1,9})?(?:[\w.<>]{1,60}\s{1,9})?(${ID})\b(?=\s{0,9}[,):])|getParameter\(\s{0,3}"(${ID})"`, "gi"),
  cs: new RegExp(String.raw`(?<=[(,]\s{0,40}(?:\[[^\]]{1,80}\]\s{0,9})?)(?:int|long|string|Guid|System\.Guid)\??\s{1,9}(${ID})\b(?=\s{0,9}[,)=])|\b(?:Query|Form|Cookies|RouteValues)\[\s{0,3}"(${ID})"`, "gi"),
  rb: new RegExp(String.raw`\b(?:params|cookies)(?:\[|\.(?:require|fetch|expect)\(\s{0,3}|\.dig\()[:"'](${ID})\b`, "g"),
  go: new RegExp(String.raw`\.?(?:Param|Params|Query|PathValue|URLParam|FormValue|PostForm|DefaultQuery|QueryParam|Get)\((?:\w{1,20},\s{0,3})?"(${ID})"`, "g"),
  rs: new RegExp(String.raw`\b(?:path|query|params|form|body|payload|data|input|info)(?:\.into_inner\(\)|\.0)?\.(${ID})\b(?!\s*\()|\bPath\(\(?\s*(?:\w{1,40},\s*){0,3}(${ID})\b`, "g"),
};
const AI_CALL = /\bchat\.completions\.(create|parse)\(|\bmessages\.(create|stream)\(|\bresponses\.(create|parse)\(|\b(generateText|streamText|generateObject|streamObject)\(|\bmodels?\.(generate_content(_stream)?|generateContent(Stream)?)\(|\b(ChatOpenAI|ChatAnthropic)\(|api\.(openai|anthropic|mistral|groq)\.(com|ai)\/|generativelanguage\.googleapis\.com|\/api\/(chat|generate)["'`]|\bInvokeModel|\brole["']?\s*(?:=>|:)\s*["'](?:system|developer)["']/;

const lineAt = (text: string, i: number) => { let n = 1; for (let at = text.indexOf("\n"); at >= 0 && at < i; at = text.indexOf("\n", at + 1)) n++; return n; };
/** Blanks comments, so a check that is switched off does not count. Lines stay where they are. */
export function withoutComments(text: string, kind: Kind): string {
  if (kind === "rs") return rustCode(text);
  let out = "", quote = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!, two = text.slice(i, i + 2);
    if (quote) {
      out += c;
      if (c === "\\" && !(quote === "`" && kind === "go")) out += text[++i] ?? "";
      else if (c === quote || (c === "\n" && quote !== "`" && kind !== "php")) quote = "";
      continue;
    }
    const line = kind === "py" || kind === "rb" ? c === "#" : two === "//" || (kind === "php" && c === "#" && text[i + 1] !== "[");
    if (line || (kind !== "py" && kind !== "rb" && two === "/*")) {
      let end = text.indexOf(line ? "\n" : "*/", i + (line ? 0 : 2));
      if (end < 0) end = text.length; else if (!line) end += 2;
      // In PHP a line comment ends where the PHP ends.
      if (line && kind === "php") { const close = text.slice(i, end).indexOf("?>"); if (close >= 0) end = i + close; }
      out += text.slice(i, end).replace(/[^\n]/g, " ");
      i = end - 1;
      continue;
    }
    // Apostrophes in the text of a page are not the start of a PHP string.
    if (c === '"' || c === "'" || (c === "`" && (kind === "js" || kind === "go"))) { if (kind !== "php" || text.lastIndexOf("<?", i) > text.lastIndexOf("?>", i)) quote = c; }
    out += c;
  }
  return out;
}
/** The index after the bracket that closes the one at `from`. Text between quotes does not count. */
export function closing(text: string, from: number, max = 60_000, /** Text between quotes can go on for several lines, as in PHP. */ long = false): number {
  const pair: Record<string, string> = { "(": ")", "{": "}", "[": "]" }, stack: string[] = [];
  let quote = "";
  for (let i = from; i < Math.min(text.length, from + max); i++) {
    const c = text[i]!;
    if (quote) { if (c === "\\") i++; else if (c === quote || (c === "\n" && quote !== "`" && !long)) quote = ""; continue; }
    if (c === '"' || c === "'" || c === "`") quote = c;
    else if (pair[c]) stack.push(pair[c]!);
    else if (c === stack.at(-1)) { stack.pop(); if (!stack.length) return i + 1; }
  }
  return Math.min(text.length, from + max);
}

export interface Source { file: string; kind: Kind; code: string }
/** Where the body of a short function such as x => f(x) ends. */
function expressionEnd(code: string, from: number): number {
  for (let i = from; i < Math.min(code.length, from + 5000); i++) {
    const c = code[i]!;
    if ("([{".includes(c)) { i = closing(code, i, 5000) - 1; continue; }
    if (c === '"' || c === "'" || c === "`") { for (i++; i < code.length && code[i] !== c; i++) if (code[i] === "\\") i++; continue; }
    if (";,)]}".includes(c)) return i;
    if (c === "\n" && /[\w$)\]}"'`]\s*$/.test(code.slice(Math.max(from, i - 40), i)) && !/^\s*[.?:&|+*/=<>-]/.test(code.slice(i, i + 200))) return i;
  }
  return Math.min(code.length, from + 5000);
}
export interface Fn { name: string; owner: string; start: number; end: number; text: string; file: string; /** Lines above it, such as decorators. */ above: string }
/** The functions and methods of a file, with their text. */
export function functionsOf({ file, kind, code }: Source): Fn[] {
  if (kind !== "php" && kind !== "js" && kind !== "py") return moreFunctions({ file, kind, code });
  const out: Fn[] = [], classes: { name: string; start: number; end: number; head: string }[] = [];
  if (kind === "py") {
    const all = [...code.matchAll(/^([ \t]*)(?:async[ \t]+)?(def|class)[ \t]+(\w+)([^\n]*)/gm)];
    for (const m of all) {
      const indent = m[1]!.length, body = m.index + m[0].length;
      let end = code.length;
      const next = new RegExp(String.raw`^[ \t]{0,${indent}}[^\s#)\]}]`, "gm"); next.lastIndex = body;
      const n = next.exec(code); if (n) end = n.index;
      const before = code.slice(0, m.index).split("\n"); let k = before.length - 2, open = 0; const deco: string[] = [];
      for (; k >= 0 && deco.length < 30; k--) { const l = before[k]!, t = l.trim(); if (!t) break; open += (t.match(/[)\]]/g) ?? []).length - (t.match(/[([]/g) ?? []).length; deco.unshift(l); if (open <= 0 && !t.startsWith("@")) { deco.shift(); break; } }
      if (m[2] === "class") classes.push({ name: m[3]!, start: m.index, end, head: m[0] });
      out.push({ name: m[3]!, owner: classes.findLast((c) => m[2] !== "class" && c.start < m.index && m.index < c.end)?.name ?? "", start: m.index, end, text: code.slice(m.index, end), file, above: deco.join("\n") });
    }
    return out;
  }
  for (const m of code.matchAll(/\bclass\s+(\w+)[^{;]{0,300}\{/g)) classes.push({ name: m[1]!, start: m.index, end: closing(code, m.index + m[0].length - 1, 400_000), head: m[0] });
  const shapes = kind === "php" ? [/\bfunction\s+&?\s*(\w+)\s*\(/g]
    : [/\bfunction\s*\*?\s+(\w+)\s*(?:<[^>()]{0,100}>)?\(/g, /\b(?:const\s|let\s|var\s|exports\.|this\.|prototype\.)\s*(\w+)\s*(?::[^=\n]{1,100})?=\s*(?:async\s*)?(?:function\s*\w*\s*)?(?:\(|\w+\s*=>)/g, /^[ \t]+(?:(?:public|private|protected|static|async)\s+)*(\w+)\s*(?:=\s*(?:async\s*)?|:\s*(?:async\s*)?(?:function\s*)?)?\(/gm];
  const seen = new Set<number>();
  for (const re of shapes) for (const m of code.matchAll(re)) {
    if (seen.has(m.index) || /^(if|for|while|switch|catch|return|function|await|new|typeof|super)$/.test(m[1]!)) continue;
    let at = m.index + m[0].length - 1;
    if (code[at] === "(") at = closing(code, at, 3000);
    const gap = /^[^;{}()]{0,200}(?:=>\s*)?/.exec(code.slice(at, at + 220))![0], arrow = /=>/.test(m[0] + gap), body = at + gap.length;
    if (code[body] !== "{" && !arrow) continue;
    const end = code[body] === "{" ? closing(code, body, 200_000, kind === "php") : expressionEnd(code, body);
    seen.add(m.index);
    const from = Math.max(code.lastIndexOf("}", m.index), code.lastIndexOf(";", m.index), code.lastIndexOf("{", m.index)) + 1;
    out.push({ name: m[1]!, owner: classes.findLast((c) => c.start < m.index && m.index < c.end)?.name ?? "", start: m.index, end, text: code.slice(m.index, end), file, above: code.slice(Math.max(from, m.index - 1500), m.index) });
  }
  return out;
}

const COMMON = /^(async|to_json|status|list|count|login|logout|add|remove|insert|build|parse|connect|read|write|lock|fetch|http|form|data|function|get|set|find|first|all|run|call|exec|execute|handle|index|show|store|update|create|delete|make|main|init|load|save|send|next|then|post|put|patch|listen|route|use|map|filter|push|log|error|render(_template)?|json|redirect|view|test|constructor|__construct|process|request|response)$/i;
const CALL = /(?<![\w$])(\w{4,60})\s*\(/g;

export async function findEntrances(root: string, isTest: (f: string) => boolean): Promise<Entrances> {
  const { files, gaps } = await projectFiles(root, await nestedRepos(root));
  const sources = (await mapLimit(files, 16, async (path): Promise<Source[]> => {
    const file = rel(root, path), kind = kindOf(file);
    if (!kind || SKIP.test(file) || isTest(file)) return [];
    try { const text = await readProjectFile(path, 1024 * 1024); return [{ file, kind, code: limited(text.length, () => withoutComments(text, kind)) }]; }
    catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") gaps.push({ file, reason: (e as Error).message }); return []; }
  })).flat();
  const fns = new Map<Source, Fn[]>(), byName = new Map<string, Fn[]>(), bySource = new Map(sources.map((s) => [s.file, s]));
  const slow = (s: Source) => { if (!gaps.some((g) => g.file === s.file)) gaps.push({ file: s.file, reason: "is too slow to read, so its pages are not listed" }); };
  for (const s of sources) {
    try { fns.set(s, limited(s.code.length, () => functionsOf(s))); } catch { fns.set(s, []); slow(s); }
    for (const f of fns.get(s)!) { const l = byName.get(f.name); if (l) l.push(f); else byName.set(f.name, [f]); }
  }

  // Which functions know who the visitor is: they look at the session themselves, or call one that does, at most two steps away.
  const knowing = new Set<string>();
  for (const [s, list] of fns) for (const f of list) if (!COMMON.test(f.name) && !CSRF.test(f.name) && KNOWS[s.kind].test(f.text)) knowing.add(f.name);
  const callers = [...fns.values()].flat().map((f) => ({ f, calls: new Set([...f.text.matchAll(CALL)].map((m) => m[1]!)) }));
  for (let step = 0; step < 2; step++) {
    const more = callers.filter(({ f, calls }) => !knowing.has(f.name) && !COMMON.test(f.name) && !CSRF.test(f.name) && [...calls].some((c) => c !== f.name && AUTH_NAME.test(c) && (knowing.has(c) || byName.has(c)))).map(({ f }) => f.name);
    for (const n of more) knowing.add(n);
  }

  /** Login checks in a piece of code. */
  const evidence = (s: Source, text: string, offset?: number): { login: string[]; maybe: string[] } => {
    const login = new Set<string>(), maybe = new Set<string>();
    const at = (i: number) => (offset === undefined ? "" : ` (line ${lineAt(s.code, offset + i)})`);
    for (const m of text.matchAll(CALL)) {
      if (/\b(function|def|class|fn|func(\s*\([^()\n]*\))?)\s*$/.test(text.slice(Math.max(0, m.index - 80), m.index)) || CSRF.test(m[1]!) || (s.kind === "rs" && /^(Not|Un)_?authorized/i.test(m[1]!)) || ((s.kind === "java" || s.kind === "cs") && !/[({=]/.test(text.slice(0, m.index)))) continue;
      if (AUTH_NAME.test(m[1]!)) login.add(`${m[1]}${at(m.index)}`); else if (knowing.has(m[1]!)) maybe.add(`${m[1]}${at(m.index)}`);
    }
    const direct = KNOWS[s.kind].exec(text);
    if (direct) login.add(`${direct[0].replace(/\s*[[(),]\s*["'`]?.*$/s, "").slice(0, 40)}${at(direct.index)}`);
    return { login: [...login], maybe: [...maybe] };
  };
  const names = (text: string) => [...text.replace(/(["'`])(?:(?!\1)[^\\\n]){0,300}\1/g, "''").matchAll(/(?<![\w$])([A-Za-z_]\w{2,60})/g)].map((m) => m[1]!).filter((n) => (AUTH_NAME.test(n) || knowing.has(n)) && !CSRF.test(n) && !COMMON.test(n));
  const idsIn = (kind: Kind, text: string) => [...new Set([...text.matchAll(IDS[kind])].map((m) => m[1] ?? m[2]!))].slice(0, 4);
  const entrances: Entrance[] = [], notes = new Set<string>();
  const add = (s: Source, start: number, what: string, text: string, more: { login?: string[]; ids?: string[]; changes?: boolean; offset?: number }) => {
    const e = evidence(s, text, more.offset);
    entrances.push({
      file: s.file, line: lineAt(s.code, start), what, changes: !!more.changes || CHANGES[s.kind].test(text), ids: [...new Set([...(more.ids ?? []), ...idsIn(s.kind, text)])].slice(0, 4),
      login: [...new Set([...(more.login ?? []), ...e.login.filter((l) => !more.login?.includes(l.replace(/ \(line \d+\)$/, "")))])].slice(0, 3), maybe: e.maybe.slice(0, 3), role: ROLE.test(text) || (more.login ?? []).some((l) => /admin|role|perm|can:/i.test(l)), csrf: CSRF.test(text), open: isOpen(what),
    });
  };
  const inPath = (path: string) => [...path.matchAll(/[:{<](?:(?:int|string|str|uuid|slug|path):)?(\w{1,40})\??[}>]?/g)].map((m) => m[1]!).filter((n) => !/^(int|str|string|uuid|slug|path)$/.test(n));

  // A router that another file only offers behind a login check: app.use("/admin", requireLogin, adminRouter).
  const mounted = new Map<string, string[]>();
  for (const s of sources) if (s.kind === "js") { const general: string[] = []; for (const m of s.code.matchAll(/\.use\s*\(/g)) {
    const args = s.code.slice(m.index, closing(s.code, m.index + m[0].length - 1, 2000));
    if (/=>|function/.test(args)) continue;
    // app.use(requireLogin) counts for everything that is added after it.
    if (!/^\.use\s*\(\s*["'`]/.test(args)) general.push(...names(args));
    const checks = [...new Set([...general, ...names(args)])];
    if (!checks.length) continue;
    for (const id of args.match(/[A-Za-z_]\w*/g) ?? []) {
      const from = new RegExp(String.raw`(?:\b${id}\b[^;\n]{0,80}(?:require\(\s*|from\s*))["'\x60](\.{1,2}/[^"'\x60]+)`).exec(s.code)?.[1];
      if (!from) continue;
      const base = posix.normalize(posix.join(posix.dirname(s.file), from)).replace(/\.[cm]?js$/, "");
      const file = [".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts"].map((e) => base + e).find((f) => bySource.has(f));
      if (file) mounted.set(file, [...(mounted.get(file) ?? []), ...checks.map((c) => `${c} in ${posix.basename(s.file)}`)]);
    }
  } }

  const laravel = sources.some((s) => s.kind === "php" && /\bRoute::(get|post|middleware|resource)\(/.test(s.code));
  // Laravel can load a file with addresses inside a group: Route::middleware("auth")->group(base_path("routes/admin.php")), or with require.
  const words = (t: string) => [...t.matchAll(/(?:middleware|can)\(\s*([^)]{0,400})\)/g)].flatMap((w) => [...w[1]!.matchAll(/["']([\w:.,-]+)["']|(\w+)::class/g)].flatMap((x) => (x[1] ? (/^(auth|can|role|permission|admin\w*|verified|signed|active)\b/.test(x[1]) ? [`middleware ${x[1]}`] : []) : AUTH_NAME.test(x[2]!) || /admin|auth/i.test(x[2]!) ? [`middleware ${x[2]}`] : [])));
  const groupsOf = new Map<Source, { start: number; end: number; login: string[] }[]>();
  const around = (s: Source, at: number) => {
    if (!groupsOf.has(s)) groupsOf.set(s, [...s.code.matchAll(/\bRoute::([^;{]{0,400})->\s*group\s*\([^{;]{0,200}\{/g)].map((g) => ({ start: g.index, end: closing(s.code, g.index + g[0].length - 1, 400_000), login: words(g[1]!) })));
    return groupsOf.get(s)!.filter((g) => g.start < at && at < g.end).flatMap((g) => g.login);
  };
  const loaded = new Map<string, string[]>();
  if (laravel) for (const s of sources) if (s.kind === "php") for (const m of s.code.matchAll(/(?:\bRoute::([^;{]{0,400})->\s*group\s*\(|\brequire(?:_once)?\b)[^;"'\n]{0,60}["']\/?([\w/.-]{1,100}\.php)["']/g)) {
    const checks = [...words(m[1] ?? ""), ...around(s, m.index)], file = m[2]!;
    if (checks.length) for (const x of sources) if (x.file === file || x.file === posix.join(posix.dirname(s.file), file)) loaded.set(x.file, [...(loaded.get(x.file) ?? []), ...checks]);
  }
  /** Whether opening a PHP file does anything: not when it only holds classes, functions or settings, or stops unless another file started it. */
  const runs = (top: string) => !/\bdefined\(\s*["']\w+["']\s*\)\s*\)?\s*\{?\s*(\|\||or\b|exit|die|return)/i.test(top)
    && /\b(echo|print|exit|die|include|include_once|require|require_once)\b|[\w\]}]\s*\(|\$_[A-Z]/.test(top.replace(/<\?(php|=)?/g, " ").replace(/^\s*return\s*(\[|array\s*\()[\s\S]*/m, "").replace(/\b(define|defined|dirname|declare|class_alias|error_reporting|ini_set|getenv|env)\s*\(/g, " "));
  const included = new Set<string>();
  const includes = (s: Source): Source[] => [...s.code.matchAll(/\b(?:include|require)(?:_once)?\b([^;\n]{1,200});/g)].flatMap((m) => {
    const tail = /["']([^"'$]*\.php)["']\s*\)?\s*$/.exec(m[1]!)?.[1]?.replace(/^(\.{0,2}\/)+/, "");
    if (!tail) return [];
    const near = posix.normalize(posix.join(posix.dirname(s.file), tail)), found = bySource.get(near) ?? sources.filter((x) => x.file === tail || x.file.endsWith(`/${tail}`)).sort((a, b) => a.file.length - b.file.length)[0];
    return found && found !== s ? [found] : [];
  });
  /** Code that runs when the file is opened: everything outside functions and classes. */
  const topLevel = (s: Source) => { let out = "", at = 0; const classes = [...s.code.matchAll(/^[ \t]*(?:(?:final|abstract|readonly)\s+)*(?:class|trait|interface|enum)\s+\w+[^{;]{0,500}\{/gm)].map((m) => ({ start: m.index, end: closing(s.code, m.index + m[0].length - 1, 400_000) })); for (const f of [...fns.get(s)!.filter((x) => !x.owner), ...classes].sort((a, b) => a.start - b.start)) if (f.start >= at) { out += s.code.slice(at, f.start) + s.code.slice(f.start, f.end).replace(/[^\n]/g, " "); at = f.end; } return out + s.code.slice(at); };
  if (!laravel) for (const s of sources) if (s.kind === "php") for (const i of includes(s)) included.add(i.file);

  for (const s of sources) try { limited(s.code.length * 4, () => {
    const { code, file } = s, list = fns.get(s)!;
    if (s.kind === "php") {
      for (const m of code.matchAll(/\bRoute::(?:[\w]+\([^;{]{0,300}?\)\s*->\s*)*(get|post|put|patch|delete|any|match|resource|apiResource)\s*\(/g)) {
        const end = code.indexOf(";", closing(code, m.index + m[0].length - 1, 5000)), all = code.slice(m.index, end < 0 ? undefined : end), path = /["']([^"']*)["']/.exec(all.slice(m[0].length).replace(/^\s*\[[^\]]*\]\s*,/, ""))?.[1] ?? "";
        const login = [...words(all), ...around(s, m.index), ...(loaded.get(file) ?? [])];
        const action = /\[\s*\\?(?:\w+\\)*(\w+)::class\s*,\s*["'](\w+)["']/.exec(all) ?? /\b(\w+)::class/.exec(all), target = action && (byName.get(action[2] ?? "__invoke") ?? []).find((f) => f.owner === action[1]);
        add(s, m.index, `${m[1]!.toUpperCase()} /${path.replace(/^\//, "")}`, target ? target.text : all, { login, ids: inPath(path), changes: !/^(get)$/.test(m[1]!) });
      }
      for (const f of list) for (const m of f.above.matchAll(/#\[(?:\w+\\)*Route\(\s*(?:path:\s*)?["']([^"']*)["']([^\]]{0,300})/g)) {
        const own = [...`${f.above}\n${[...code.matchAll(new RegExp(String.raw`((?:#\[[^\n]*\n\s*)*)(?:final\s+|abstract\s+)*class\s+${f.owner}\b`, "g"))][0]?.[1] ?? ""}`.matchAll(/IsGranted\(\s*["']?([\w:]+)/g)].map((x) => `IsGranted ${x[1]}`);
        add(s, f.start, `${/POST|PUT|PATCH|DELETE/.exec(m[2]!)?.[0] ?? "GET"} ${m[1]}`, f.text, { login: own, ids: inPath(m[1]!), offset: f.start });
      }
      if (laravel ? !/^public\//.test(file) : included.has(file)) return;
      const top = topLevel(s), pages = /\?>\s*<|^\s*<(?!\?)/.test(top);
      if (/^#!/.test(code) || /php_sapi_name\(\)\s*!==?\s*["']cli|PHP_SAPI\s*!==?\s*["']cli/.test(top) || !(pages || runs(top))) return;
      const login: string[] = [];
      const deep = (x: Source, step: number, chain: Set<string>) => { for (const i of includes(x)) if (!chain.has(i.file)) { chain.add(i.file); const e = evidence(i, topLevel(i)); if (e.login.length) login.push(`${e.login[0]} in ${posix.basename(i.file)}`); if (step < 2) deep(i, step + 1, chain); } };
      deep(s, 0, new Set([file]));
      add(s, 0, `page /${file}`, top, { login, offset: 0 });
    } else if (s.kind === "js") {
      const before = [...(mounted.get(file) ?? [])];
      const uses = [...code.matchAll(/\b\w+\.(?:use|addHook)\s*\(/g)].map((m) => { const args = code.slice(m.index, closing(code, m.index + m[0].length - 1, 2000)); return { at: m.index, path: /\(\s*["'`]([^"'`]*)["'`]/.exec(args)?.[1], checks: /preHandler|onRequest|=>|function/.test(args) && !/preHandler|onRequest/.test(args) ? [] : names(args) }; }).filter((u) => u.checks.length);
      const handler = (args: string) => { const last = /(?:^|[\s,.(])([A-Za-z_]\w*)\s*\)?\s*\)$/.exec(args)?.[1]; return last && !/=>|function/.test(args) ? (byName.get(last) ?? []).slice(0, 1).map((f) => f.text).join("") : ""; };
      for (const m of code.matchAll(/\b(\w+)\.(get|post|put|patch|delete|del|all)\s*(?:<[^>()]{0,200}>)?\(\s*(["'`])([^"'`\n]{0,200})\3\s*,/g)) {
        const whole = code.slice(m.index, closing(code, m.index + m[0].indexOf("("), 60_000));
        if (!/^(\/|\*|$)/.test(m[4]!) || /^(axios|http|https|client|api[cC]lient|request|supertest|agent|cache|redis|api|sdk|ky|got|superagent|\$)$/.test(m[1]!) || /\bawait\s+$/.test(code.slice(Math.max(0, m.index - 12), m.index)) || !(/=>|\bfunction\b/.test(whole) || /,\s*[\w.[\]]+\s*\)?\s*\)$/.test(whole))) continue;
        const head = whole.slice(0, Math.max(0, whole.search(/=>|\bfunction\b/)) || undefined);
        const login = [...before, ...uses.filter((u) => u.at < m.index && (!u.path || m[4]!.startsWith(u.path))).flatMap((u) => u.checks), ...names(head.slice(m[0].length))];
        add(s, m.index, `${m[2]!.toUpperCase()} ${m[4] || "/"}`, whole + handler(whole), { login, ids: inPath(m[4]!), changes: !/get|all/.test(m[2]!), offset: m.index });
      }
      // router.route("/x").get(check, show).post(check, save)
      for (const m of code.matchAll(/\.route\(\s*(["'`])([^"'`\n]{0,200})\1\s*\)/g)) for (let at = m.index + m[0].length, k = 0; k < 8; k++) {
        const verb = /^\s*\.(get|post|put|patch|delete|all)\s*\(/.exec(code.slice(at, at + 200));
        if (!verb) break;
        const from = at + verb[0].length - 1, end = closing(code, from), args = code.slice(from, end), inline = args.search(/=>|\bfunction\b/);
        add(s, at + verb[0].search(/\S/), `${verb[1]!.toUpperCase()} ${m[2]}`, args + handler(args), { login: [...before, ...uses.filter((u) => u.at < m.index && (!u.path || m[2]!.startsWith(u.path))).flatMap((u) => u.checks), ...names(inline < 0 ? args : args.slice(0, inline))], ids: inPath(m[2]!), changes: !/get|all/.test(verb[1]!), offset: from });
        at = end;
      }
      const next = /(?:^|\/)app\/(.*?)\/?route\.[jt]sx?$/.exec(file)?.[1], api = /(?:^|\/)pages\/(api\/.*)\.[jt]sx?$/.exec(file)?.[1];
      if (next !== undefined) for (const m of code.matchAll(/\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b/g)) {
        const f = list.find((x) => x.name === m[1] && Math.abs(x.start - m.index) < 40);
        add(s, m.index, `${m[1]} /${next.replace(/\([^)]*\)\//g, "")}`, f?.text ?? code.slice(m.index, m.index + 3000), { login: names(/^[^\n{]{0,200}/.exec(code.slice(m.index))![0]), ids: [...next.matchAll(/\[\.{0,3}(\w+)\]/g)].map((x) => x[1]!), changes: m[1] !== "GET", offset: m.index });
      }
      if (api) add(s, Math.max(0, code.indexOf("export default")), `any /${api}`, code, { ids: [...api.matchAll(/\[\.{0,3}(\w+)\]/g)].map((x) => x[1]!), offset: 0 });
      if (/^\s*["']use server["']/.test(code)) for (const m of code.matchAll(/\bexport\s+(?:async\s+function|const)\s+(\w+)/g)) { const f = list.find((x) => x.name === m[1]); if (f) add(s, m.index, `server action ${m[1]}`, f.text, { changes: true, offset: f.start }); }
      for (const f of list) for (const m of f.above.matchAll(/@(Get|Post|Put|Patch|Delete|All)\(\s*(?:["'`]([^"'`]*)["'`])?/g)) {
        const cls = f.owner ? new RegExp(String.raw`((?:@\w+\([^)]*\)\s*)*)(?:export\s+)?(?:default\s+)?class\s+${f.owner}\b`).exec(code)?.[1] ?? "" : "", guards = [...`${cls}\n${f.above}`.matchAll(/UseGuards\(([^)]*)\)/g)].map((x) => `UseGuards ${x[1]!.trim()}`);
        add(s, f.start, `${m[1]!.toUpperCase()} /${[/Controller\(\s*["'`]([^"'`]*)/.exec(cls)?.[1], m[2]].filter(Boolean).join("/")}`, f.text, { login: guards, ids: inPath(m[2] ?? ""), changes: !/Get|All/.test(m[1]!), offset: f.start });
      }
      if (/(^|\/)(middleware|proxy)\.[jt]s$/.test(file) && KNOWS.js.test(code)) notes.add(`${file} looks at the login too. Check for which addresses it runs.`);
    } else if (s.kind === "py") {
      const wide = [...code.matchAll(/\b(?:APIRouter|FastAPI|Blueprint)\s*\(/g)].flatMap((m) => names(code.slice(m.index, closing(code, m.index + m[0].length - 1, 2000))));
      for (const f of list) if (/@\w+\.before_request/.test(f.above)) wide.push(...evidence(s, f.text).login.map((l) => `${l} before every request`));
      for (const f of list) for (const m of f.above.matchAll(/@\w+(?:\.\w+)*\.(route|get|post|put|patch|delete|api_route)\s*\(\s*[rf]?["']([^"']*)["']([^@]{0,400})/g)) {
        const how = m[1] === "route" || m[1] === "api_route" ? /POST|PUT|PATCH|DELETE/.exec(m[3]!)?.[0] ?? "GET" : m[1]!.toUpperCase();
        const params = f.text.slice(0, closing(f.text, f.text.indexOf("("), 5000));
        add(s, f.start, `${how} ${m[2]}`, f.text, { login: [...wide, ...names(f.above.replace(/@\w+(\.\w+)*\.(route|get|post|put|patch|delete|api_route)/g, " ")), ...names(params.slice(params.indexOf("(")))], ids: inPath(m[2]!), changes: how !== "GET", offset: f.start });
      }
      for (const m of code.matchAll(/\b(?:add_url_rule|register_view)\s*\(/g)) {
        const args = code.slice(m.index, closing(code, m.index + m[0].length - 1, 3000)), view = /view_func\s*=\s*(?:\w+\.)*?(\w+)\s*(?:\.as_view|[,)])/.exec(args)?.[1], paths = [...args.matchAll(/["'](\/[^"']*)["']/g)].map((x) => x[1]!);
        const f = view ? list.find((x) => x.name === view) : undefined;
        if (!f || !paths.length) continue;
        const deco = /\bdecorators\s*=\s*[[(]/.exec(f.text), decorators = deco ? f.text.slice(deco.index, closing(f.text, deco.index + deco[0].length - 1, 3000)) : "";
        add(s, f.start, `any ${paths[0]}`, f.text, { login: [...wide, ...names(f.above), ...names(decorators)], ids: inPath(paths[0]!), offset: f.start });
      }
      if (/\burlpatterns\b/.test(code)) for (const m of code.matchAll(/\b(?:re_)?path\s*\(\s*r?["']([^"']*)["']\s*,\s*((?:\w+\()?)(?:\w+\.)*?(\w+)(\.as_view)?\s*[(,)]/g)) {
        if (m[3] === "include" || /^include\(/.test(m[2]!)) continue;
        // A view is a function or class of its own, usually in a file called views next to the list of addresses.
        const folder = posix.dirname(file), near = (x: Fn) => (x.file.startsWith(folder) ? 2 : 0) + (/views?\b/.test(x.file) ? 1 : 0), f = (byName.get(m[3]!) ?? []).filter((x) => x.file.endsWith(".py") && !x.owner).sort((a, b) => near(b) - near(a))[0];
        const target = f && bySource.get(f.file);
        if (!f || !target) { add(s, m.index, `any /${m[1]}`, "", { login: names(m[2]!), ids: inPath(m[1]!) }); continue; }
        const mixins = f.text.startsWith("class") || /^\s*class/.test(f.text) ? [...f.text.split("\n", 1)[0]!.matchAll(/\b(\w*(?:LoginRequired|PermissionRequired|UserPassesTest|StaffRequired)\w*)/g)].map((x) => x[1]!) : [];
        const drf = /permission_classes\s*=\s*[[(]([^\])]*)/.exec(f.text)?.[1]?.trim();
        add(target, f.start, `any /${m[1]}`, f.text, { login: [...names(m[2]!), ...names(f.above), ...mixins, ...(drf && !/AllowAny/.test(drf) ? [`permission_classes ${drf}`] : [])], ids: inPath(m[1]!), offset: f.start });
      }
      if (/\bMIDDLEWARE\b/.test(code) && /LoginRequiredMiddleware/.test(code)) notes.add("LoginRequiredMiddleware is on, so Django asks for a login everywhere except where a view says otherwise.");
      if (/DEFAULT_PERMISSION_CLASSES/.test(code)) notes.add(`${file} sets DEFAULT_PERMISSION_CLASSES for all API views.`);
    }
  }); } catch { slow(s); }
  const more = sources.filter((s) => s.kind !== "php" && s.kind !== "js" && s.kind !== "py");
  if (more.length) try {
    limited(more.reduce((n, s) => n + s.code.length, 0) * 4, () => findMore({ sources: more, fnsOf: (s) => fns.get(s) ?? [], byName, notes, inPath, names, knows: (t) => KNOWS.rs.test(t), add: (f) => add(f.source, f.start, f.what, f.text, f) }));
  } catch { gaps.push({ file: "Java, C#, Ruby, Go and Rust files", reason: "are too slow to read, so not all of their pages are listed" }); }
  const ai = sources.flatMap((s) => { const m = AI_CALL.exec(s.code); return m ? [{ file: s.file, line: lineAt(s.code, m.index) }] : []; });
  if (files.some((f) => /(^|\/)config\/packages\/security\.ya?ml$/.test(rel(root, f)))) notes.add("config/packages/security.yaml can ask for a login too. Compare its access_control with the list.");
  if (files.some((f) => /(^|\/)\.ht(access|passwd)$/.test(rel(root, f)))) notes.add("An .htaccess file can close folders too. This list does not take that into account.");
  const seen = new Set<string>(), unique = entrances.filter((e) => { const k = `${e.file}:${e.line}:${e.what}`; return seen.has(k) ? false : (seen.add(k), true); });
  return { entrances: unique.sort((a, b) => weight(b) - weight(a) || a.file.localeCompare(b.file) || a.line - b.line), ai, files: sources.length, included: included.size, notes: [...notes], gaps };
}

/** What to read first: no check seen, and something to lose. */
export const weight = (e: Entrance) => (e.login.length ? 0 : e.maybe.length ? 4 : 8) + (e.changes ? 3 : 0) + (e.ids.length ? 2 : 0) + (e.role ? 0 : 1) - (e.open ? 6 : 0);
