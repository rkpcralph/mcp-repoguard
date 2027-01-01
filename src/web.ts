/** Checks for JavaScript, TypeScript and Python web code: what a visitor sends must not end up in a command, a query, a file name or a page. */

import type { Carrier } from "./carry.ts";
import { argument, each, GUARD, matches, meta } from "./php.ts";

const code = String.raw;
/**
 * Calls in the project's own code are trusted: what a lookup returns is not what the visitor typed. These calls do hand their input back.
 * The functions that a rule looks for must be in these lists too, or the rule skips them.
 */
const trust = (functions: string, methods: string) => ({ exact: true, "pattern-either": [
  { patterns: [{ pattern: "$F(...)" }, matches("$F", `^(?!(${functions})$)[A-Za-z_$][\\w$]*$`)] },
  { patterns: [{ pattern: "$O.$M(...)" }, matches("$M", `^(?!(${methods})$).*`)] },
] });
/** A comparison with a fixed list, such as ALLOWED.includes(x), leaves only known values. */
const FIXED_LIST = code`(?i)^[\w.$]*(allow|valid|permit|known|safe|white|trusted|supported)[\w.$]*$|(?-i:^[A-Z][A-Z0-9_]+$)`;
/** Only the start of an address decides which server it goes to, so text behind a fixed start is harmless there. */
const behindStart = (template: string) => [
  { patterns: [{ pattern: "$A + $B" }, { "focus-metavariable": "$B" }, matches("$A", code`(?s)^(?!["'\x60](https?:)?(//)?["'\x60]$).*`)] },
  { patterns: [{ pattern: "$TEXT" }, matches("$TEXT", template)] },
];
const OWN_START = code`(https?://[^/$\{"'\x60]+[/?#]|/[^/\\$\{"'\x60]|\.{1,2}/|\?|\$?\{(process\.env|os\.environ|settings\.|config\.|this\.|self\.|[A-Z][A-Z0-9_]*\}|\w*(base|api|origin|endpoint)\w*\}))`;

/** The start of a database command, to recognize text that is one wherever it is used. */
const SQL_TEXT = code`(select\b.*\bfrom|update\b.*\bset|delete\s+from|insert\s+(ignore\s+)?into|replace\s+into)\s.*`;

/** The same in "if (x && allowed(x)) { ... }", where the check does not always run. */
const guardedInside = (...shapes: string[]) => ({ patterns: [{ "pattern-either": shapes.map((s) => ({ "pattern-inside": s })) }, matches("$F", `^${GUARD}$`), { pattern: "$X" }] });
const JS_GUARDED = guardedInside("if (<... $F($X, ...) ...>) { ... }", "if (<... $O.$F($X, ...) ...>) { ... }"), PY_GUARDED = guardedInside("if <... $F($X, ...) ...>:\n  ...", "if <... $O.$F($X, ...) ...>:\n  ...");
const GUARDED = { "by-side-effect": true, patterns: [{ "pattern-either": each(["$F($X, ...)", "$O.$F($X, ...)"]) }, matches("$F", `^${GUARD}$`), { "focus-metavariable": "$X" }] };

interface Kind { id: string; message: string; about: ReturnType<typeof meta>; safe?: object[]; sinks: object[]; from?: object[]; severity?: string }
const build = (languages: string[], sources: object[], safe: object[]) => (k: Kind) => ({
  id: k.id, languages, severity: k.severity ?? "ERROR", mode: "taint", message: k.message, metadata: k.about,
  "pattern-sources": k.from ?? sources, "pattern-sanitizers": [...safe, ...(k.safe ?? [])], "pattern-sinks": k.sinks,
});
export const TEXT = {
  command: "Visitor input is part of a command that runs on the server, so a visitor may run commands of their own. Avoid the command, or pass the values as a separate list without a shell.",
  code: "Visitor input is run as program code, so a visitor may take over the server. Do not evaluate it.",
  sql: "Visitor input is part of a database command, so a visitor may read or change other data. Pass values separately, with placeholders in the command.",
  request: "Visitor input decides which address the server connects to, so a visitor may reach internal systems. Check the host against a fixed list.",
  file: "Visitor input is part of a file name, so a visitor may reach other files on the server. Keep only the base name, or choose from a fixed list.",
  redirect: "Visitor input decides where the visitor is sent, so a link to this site can lead to a fake one. Allow only addresses within the site.",
  page: "Visitor input is placed in the page, apparently without escaping, so a crafted link can run a script in the visitor's browser. Escape it, or use a template.",
};
const XSS = "Cross-Site-Scripting (XSS)", SSRF = "Server-Side Request Forgery (SSRF)";

// ---- JavaScript and TypeScript
const JS_REQUEST = code`^(this\.)?(req|request|ctx|context|c)(\.(req|request))?$`;
const JS_INPUT: object[] = [
  // request.query("SELECT ...") is a database call in some packages, so a call does not count here.
  { patterns: [{ pattern: "$REQ.$PART" }, { "pattern-not-inside": "$REQ.$PART(...)" }, matches("$REQ", JS_REQUEST), matches("$PART", "^(query|body|params|cookies|headers|files|file|payload)$")] },
  { patterns: [{ pattern: "$REQ.$READ(...)" }, matches("$REQ", JS_REQUEST), matches("$READ", "^(json|formData|text|param|header)$")] },
  { patterns: [{ pattern: "$REQ.query($KEY)" }, matches("$REQ", code`^(c|ctx|context)\.req$`)] },
  { patterns: [{ "pattern-either": [{ pattern: "$REQ.nextUrl.searchParams" }, { pattern: "$REQ.url" }, { pattern: "$REQ.originalUrl" }] }, matches("$REQ", JS_REQUEST)] },
];
const JS_BACK_F = "String|decodeURIComponent|decodeURI|unescape|join|resolve|normalize|format|require|eval|exec|execSync|fetch|spawn|spawnSync|got|axios|request|needle|redirect";
const JS_BACK_M = "trim|trimStart|trimEnd|toString|valueOf|replace|replaceAll|concat|slice|substring|substr|toLowerCase|toUpperCase|split|join|resolve|normalize|padStart|padEnd|repeat|map|filter|flat|flatMap|reverse|at|pop|shift|find|reduce|format|parse|stringify|assign|entries|values|keys|from|get|getAll|json|formData|text|param|header|query|raw|then";
const JS_NUMBER = [
  ...each(["Number(...)", "parseInt(...)", "parseFloat(...)", "Number.parseInt(...)", "Number.parseFloat(...)", "Boolean(...)", "Math.$M(...)", "encodeURIComponent(...)", "typeof $X", "+$X", "$X === $Y", "$X !== $Y", "$X == $Y", "$X != $Y", "$X.length"]),
  { patterns: [{ pattern: "$LIST[$KEY]" }, { "focus-metavariable": "$KEY" }] },
  { "by-side-effect": true, patterns: [{ "pattern-either": [{ pattern: "$LIST.includes($X)" }, { pattern: "$LIST.has($X)" }] }, matches("$LIST", FIXED_LIST), { "focus-metavariable": "$X" }] },
];
const FS = "readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync|open|openSync";
const JS_SQL = code`query|execute|raw|whereRaw|orWhereRaw|havingRaw|orderByRaw|groupByRaw|selectRaw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe`;
const JS_LOOKED_FOR = `${GUARD}|${FS}|${JS_SQL}|exec|execSync|execAsync|execPromise|spawn|spawnSync|eval|evaluate|runInNewContext|runInThisContext|runInContext|\\$where|all|run|each|prepare|post|put|patch|delete|head|request|stream|sendFile|download|redirect|send|write|end|includes|has`;
const js = build(["javascript", "typescript"], JS_INPUT, [...JS_NUMBER, trust(`${JS_BACK_F}|${JS_LOOKED_FOR}`, `${JS_BACK_M}|${JS_LOOKED_FOR}`)]);
const jsUntrusting = build(["javascript", "typescript"], JS_INPUT, JS_NUMBER);
const method = (object: string, names: string, regex = "") => argument(`${object}.$RUN($ARG, ...)`, "$ARG", matches("$RUN", `^(${names})$`), ...(regex ? [matches(object, regex)] : []));
/** An object is sent as JSON, not as a page. */
const JS_ESCAPES = [{ pattern: "({...})" }, { patterns: [{ "pattern-either": [{ pattern: "$F(...)" }, { pattern: "$O.$F(...)" }] }, matches("$F", "(?i)^(escape.*|.*escape(html|xml)?|sanitize.*|purify|encode.*|stringify)$")] }];
const JS_PAGE = [argument("$RES.$RUN($ARG)", "$ARG", matches("$RES", code`^(res|response|reply)(\.(status|type|code)\(.*\))?$`), matches("$RUN", "^(send|write|end)$"))];
const JS_SQL_TAG = [{ pattern: "sql`...`" }, { pattern: "SQL`...`" }, { pattern: "$O.sql`...`" }, { pattern: "$O.escape(...)" }, { pattern: "$O.escapeId(...)" }];

const JS_KINDS: Kind[] = [], PY_KINDS: Kind[] = [];
/** Kinds that are also followed through the project's own functions, into other files. */
const followed = (list: Kind[], make: (k: Kind) => object) => (k: Kind) => { list.push(k); return make(k); };
const jsf = followed(JS_KINDS, js), pyf = followed(PY_KINDS, (k) => py(k));

const javascript = [
  jsf({ id: "js-command-from-request", message: TEXT.command, about: meta("Command Injection", "HIGH"), sinks: [
    ...["exec", "execSync", "execAsync", "execPromise"].map((f) => argument(`${f}($ARG, ...)`)),
    method("$CP", "exec|execSync|execAsync", code`(?i)^(cp|proc|child|child_?process|shell|shelljs|require\(.*\))$`),
    ...["spawn", "spawnSync", "$CP.spawn", "$CP.spawnSync"].map((f) => argument(`${f}($ARG, ..., {..., shell: true, ...})`)),
  ] }),
  jsf({ id: "js-code-from-request", message: TEXT.code, about: meta("Code Injection", "HIGH"), sinks: [
    argument("eval($ARG)"), argument("new Function(..., $ARG)"), argument("Function(..., $ARG)"), method("$VM", "runInNewContext|runInThisContext|runInContext"), argument("new vm.Script($ARG, ...)"),
  ] }),
  js({ id: "js-formula-from-request", message: "Visitor input is evaluated as a formula, query or script. Older versions of such packages let a visitor run any code. Keep the package up to date and limit what is accepted.", about: meta("Code Injection", "HIGH", "MEDIUM"), sinks: [argument("$M.eval($ARG, ...)"), argument("$M.evaluate($ARG, ...)")] }),
  jsf({ id: "js-nosql-where-from-request", message: "Visitor input is part of a $where condition, which MongoDB runs as JavaScript. A visitor may read other data or stall the database. Use normal conditions such as { name: value }.", about: meta("NoSQL Injection", "HIGH"), sinks: [
    argument("({..., $where: $ARG, ...})"), argument("$Q.$where($ARG)"),
  ] }),
  jsf({ id: "js-sql-from-request", message: TEXT.sql, about: meta("SQL Injection", "HIGH", "MEDIUM"), safe: JS_SQL_TAG, sinks: [
    method("$DB", JS_SQL.replace("|execute|", "|")),
    method("$DB", "execute", code`(?i).*(db|pool|conn|client|sql|knex|sequelize|prisma|quer|tx|trx|transaction|pg|database)\w*(\(\))?$`),
    // Many objects have a get() or run(), so there the text itself has to look like SQL.
    argument("$DB.$RUN($ARG, ...)", "$ARG", matches("$RUN", "^(all|get|run|each|exec|prepare)$"), matches("$ARG", code`(?is)^["'\x60]\s*(select|insert|update|delete|replace|with)\s.*`)),
  ] }),
  jsf({ id: "js-server-request-from-visitor", message: TEXT.request, about: meta(SSRF, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart("^\\x60" + OWN_START), GUARDED, JS_GUARDED], sinks: [
    argument("fetch($ARG, ...)"), argument("got($ARG, ...)"), argument("axios($ARG, ...)"), argument("needle($M, $ARG, ...)"), argument("axios({..., url: $ARG, ...})"),
    method("$HTTP", "get|post|put|patch|delete|head|request|stream", "^(axios|got|needle|superagent|http|https|request|undici|ky)$"),
  ] }),
  jsf({ id: "js-file-name-from-request", message: TEXT.file, about: meta("Path Traversal", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: each(["$P.basename(...)", "basename(...)"]), sinks: [
    method("$FS", FS, code`(?i)^(fs|fsp|fse|fs_?promises|fs\.promises|promises)$`),
    ...FS.split("|").filter((f) => /File|Stream/.test(f)).map((f) => argument(`${f}($ARG, ...)`)),
    argument("$RES.$RUN($ARG, ...)", "$ARG", matches("$RUN", "^(sendFile|download)$"), { "pattern-not": "$RES.$RUN($ARG, {..., root: $ROOT, ...}, ...)" }),
  ] }),
  js({ id: "js-redirect-from-request", message: TEXT.redirect, about: meta("Open Redirect", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart("^\\x60" + OWN_START), GUARDED, JS_GUARDED], sinks: [
    argument("$RES.redirect($ARG)"), argument("$RES.redirect($STATUS, $ARG)"), argument("redirect($ARG, ...)"),
  ] }),
  js({ id: "js-page-from-request", message: TEXT.page, about: meta(XSS, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: JS_ESCAPES, sinks: JS_PAGE }),
  // The same for everything the project's own functions return: mostly stored data, so only a weak hint.
  jsUntrusting({ id: "js-page-after-own-function", message: TEXT.page, about: meta(XSS, "MEDIUM", "LOW"), severity: "WARNING", safe: JS_ESCAPES, sinks: JS_PAGE }),
];

// ---- Python
const PY_REQUEST = code`^(self\.)?(flask\.)?request$`;
const HANDLER = ["def", "async def"];
const PY_INPUT: object[] = [
  { patterns: [{ pattern: "$REQ.$PART" }, matches("$REQ", PY_REQUEST), matches("$PART", "^(args|form|values|data|json|cookies|headers|files|query_string|GET|POST|COOKIES|META|FILES|body|query_params|path_params)$")] },
  { patterns: [{ pattern: "$REQ.$READ(...)" }, matches("$REQ", PY_REQUEST), matches("$READ", "^(get_json|get_data|json|form|body)$")] },
  // Text and models that FastAPI and Flask pass to the function of a page. Numbers and the application's own objects are not visitor text.
  ...HANDLER.flatMap((def) => ["$P: $T", "$P: $T = $D"].map((p) => ({ patterns: [
    { "pattern-inside": `@$APP.$VERB(...)\n${def} $NAME(..., ${p}, ...): ...` }, { "focus-metavariable": "$P" }, matches("$VERB", "^(get|post|put|patch|delete|route|api_route)$"),
    matches("$T", code`^(?!(int|float|bool|UUID|date|datetime|Decimal)\b)(?!(?i:.*(session|dep\b|depends|database|\bdb\b|service|request|response|current|client|settings|tasks|repo|engine|int\b|float|bool|uuid))).*`),
    ...(p.includes("$D") ? [matches("$D", code`(?s)^(?!(Depends|Security)\b).*`)] : []),
  ] }))),
  { patterns: [{ "pattern-inside": "@$APP.route($PATH, ...)\ndef $NAME(..., $P, ...): ..." }, { "focus-metavariable": "$P" }, matches("$PATH", code`(?s)^(?!.*<(int|float|uuid):).*<.*`)] },
];
const PY_BACK_F = "str|repr|format|list|tuple|dict|set|sorted|reversed|bytes|bytearray|map|filter|next|iter|max|min|unquote|unquote_plus|text|Markup|mark_safe|open|eval|exec|compile|system|popen|urlopen|redirect|HttpResponse|HTMLResponse|make_response|send_file|Path|join";
const PY_BACK_M = "get|getlist|getvalue|pop|items|values|keys|to_dict|dict|model_dump|copy|format|join|strip|lstrip|rstrip|lower|upper|title|capitalize|replace|split|rsplit|splitlines|partition|rpartition|removeprefix|removesuffix|encode|decode|read|loads|dumps|unquote|unquote_plus|get_json|get_data|json|form|body|joinpath|normpath|abspath|text|Path|mark_safe|Markup|b64decode";
const PY_NUMBER = [
  ...each(["int(...)", "float(...)", "bool(...)", "len(...)", "uuid.UUID(...)", "UUID(...)", "isinstance(...)", "$X == $Y", "$X != $Y", "quote(...)", "quote_plus(...)", "urllib.parse.quote(...)", "urlencode(...)", "$X.isdigit()"]),
  { patterns: [{ pattern: "$LIST[$KEY]" }, { "focus-metavariable": "$KEY" }] },
  { "by-side-effect": true, patterns: [{ "pattern-either": [{ pattern: "$X in $LIST" }, { pattern: "$X not in $LIST" }] }, matches("$LIST", FIXED_LIST), { "focus-metavariable": "$X" }] },
];
const PY_LOOKED_FOR = GUARD + "|system|popen|getoutput|getstatusoutput|create_subprocess_shell|run|call|check_call|check_output|Popen|eval|exec|execute|executemany|executescript|raw|read_sql|read_sql_query|exec_driver_sql|RawSQL|post|put|patch|delete|head|request|stream|urlopen|urlretrieve|FileResponse|RedirectResponse|HttpResponseRedirect|remove|unlink|listdir|rmdir|makedirs|mkdir|rmtree";
const py = build(["python"], PY_INPUT, [...PY_NUMBER, trust(`${PY_BACK_F}|${PY_LOOKED_FOR}`, `${PY_BACK_M}|${PY_LOOKED_FOR}|open|send_file|redirect`)]);
const PY_ESCAPES = each(["escape(...)", "$M.escape(...)", "conditional_escape(...)", "format_html(...)", "bleach.clean(...)", "nh3.clean(...)", "json.dumps(...)", "jsonify(...)"]);
const PY_WEB = "get|post|put|patch|delete|head|request|stream";

const python = [
  pyf({ id: "py-command-from-request", message: TEXT.command, about: meta("Command Injection", "HIGH"), safe: each(["shlex.quote(...)", "quote(...)"]), sinks: [
    argument("os.system($ARG)"), argument("os.popen($ARG, ...)"), argument("subprocess.getoutput($ARG)"), argument("subprocess.getstatusoutput($ARG)"), argument("asyncio.create_subprocess_shell($ARG, ...)"),
    argument("subprocess.$RUN($ARG, ..., shell=True, ...)"),
  ] }),
  pyf({ id: "py-code-from-request", message: TEXT.code, about: meta("Code Injection", "HIGH"), sinks: [argument("eval($ARG, ...)"), argument("exec($ARG, ...)")] }),
  pyf({ id: "py-sql-from-request", message: TEXT.sql, about: meta("SQL Injection", "HIGH", "MEDIUM"), safe: each(["$Q.filter(...)", "$Q.where(...)", "$Q.values(...)", "$Q.in_(...)", "select(...)", "$SA.select(...)"]), sinks: [
    method("$DB", "execute|executemany|executescript|raw|read_sql|read_sql_query|exec_driver_sql"), argument("text($ARG)"), argument("$SA.text($ARG)", "$ARG", matches("$SA", "^(sa|sqlalchemy|db)$")), argument("RawSQL($ARG, ...)"),
    { exact: true, patterns: [{ pattern: "$TEXT" }, matches("$TEXT", code`(?is)^[\s(]*[frbu]{0,2}["']+\s*${SQL_TEXT}`)] },
  ] }),
  pyf({ id: "py-server-request-from-visitor", message: TEXT.request, about: meta(SSRF, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart(code`^[fF]["']+` + OWN_START), GUARDED, PY_GUARDED], sinks: [
    argument(`$HTTP.$RUN($ARG, ...)`, "$ARG", matches("$HTTP", code`^(requests|httpx|urllib3|(aiohttp_|http_)?(session|client))$`), matches("$RUN", `^(${PY_WEB})$`)),
    argument("urllib.request.urlopen($ARG, ...)"), argument("urlopen($ARG, ...)"), argument("urllib.request.urlretrieve($ARG, ...)"),
  ] }),
  pyf({ id: "py-file-name-from-request", message: TEXT.file, about: meta("Path Traversal", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: each(["secure_filename(...)", "$M.secure_filename(...)", "os.path.basename(...)", "basename(...)", "safe_join(...)"]), sinks: [
    argument("open($ARG, ...)"), argument("io.open($ARG, ...)"), argument("send_file($ARG, ...)"), argument("FileResponse($ARG, ...)"), argument("FileResponse(..., path=$ARG, ...)"),
    argument("os.$RUN($ARG, ...)", "$ARG", matches("$RUN", "^(remove|unlink|listdir|rmdir|makedirs|mkdir|open)$")), argument("shutil.rmtree($ARG, ...)"),
  ] }),
  py({ id: "py-redirect-from-request", message: TEXT.redirect, about: meta("Open Redirect", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart(code`^[fF]["']+` + OWN_START), GUARDED, PY_GUARDED], sinks: [
    argument("redirect($ARG, ...)"), argument("RedirectResponse($ARG, ...)"), argument("RedirectResponse(..., url=$ARG, ...)"), argument("HttpResponseRedirect($ARG, ...)"),
  ] }),
  py({ id: "py-page-from-request", message: TEXT.page, about: meta(XSS, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...PY_ESCAPES, ...each(["{...}", "subprocess.$RUN(...)", "requests.$RUN(...)", "httpx.$RUN(...)", "open(...)"])], sinks: [
    argument("HttpResponse($ARG, ...)"), argument("HTMLResponse($ARG, ...)"), argument("HTMLResponse(..., content=$ARG, ...)"), argument("make_response($ARG, ...)"), argument("mark_safe($ARG)"), argument("Markup($ARG)"),
    // Flask sends returned text as a page; FastAPI sends it as JSON.
    { exact: true, patterns: [{ "pattern-inside": "from flask import $ANY\n...\n" }, { "pattern-inside": "@$APP.$ROUTE(...)\ndef $NAME(...): ..." }, { pattern: "return $ARG" }, { "focus-metavariable": "$ARG" }] },
  ] }),
];

// ---- Through the project's own functions, into other files
const JS_GIVEN = [{ patterns: [{ "pattern-either": ["function $OWN(..., $GIVEN, ...) { ... }", "(..., $GIVEN, ...) => { ... }", "(..., $GIVEN, ...) => $E"].map((p) => ({ "pattern-inside": p })) }, { "focus-metavariable": "$GIVEN" }] }];
const PY_GIVEN = [{ patterns: [{ "pattern-inside": "def $OWN(..., $GIVEN, ...): ..." }, { "focus-metavariable": "$GIVEN" }, matches("$GIVEN", "^(?!(self|cls)$).*")] }];
const isJs = (kind: string) => kind.startsWith("js-");
/** The functions that put one of their parameters in a dangerous place. */
export const carrierRules = () => JSON.stringify({ rules: [...JS_KINDS.map((k) => js({ ...k, from: JS_GIVEN })), ...PY_KINDS.map((k) => py({ ...k, from: PY_GIVEN }))].map((r) => ({ ...r, severity: "INFO", message: "$GIVEN" })) });

/**
 * Calls of those functions. `given`: with a parameter of the function around it, to find the next step. Otherwise with what a visitor sends.
 * The number at the end of the id is the place in the list of carriers.
 */
export const callRules = (carriers: Carrier[], given: boolean) => JSON.stringify({ rules: carriers.map((c, n) => {
  const script = isJs(c.kind), k = (script ? JS_KINDS : PY_KINDS).find((x) => x.id === c.kind)!, before = Array.from({ length: c.at }, (_, i) => `$A${i}, `).join("");

  const names = `${script ? `${JS_BACK_F}|${JS_LOOKED_FOR}` : `${PY_BACK_F}|${PY_LOOKED_FOR}`}|${c.name}`, methods = `${script ? `${JS_BACK_M}|${JS_LOOKED_FOR}` : `${PY_BACK_M}|${PY_LOOKED_FOR}|open|send_file|redirect`}|${c.name}`;
  const make = script ? build(["javascript", "typescript"], given ? JS_GIVEN : JS_INPUT, [...JS_NUMBER, trust(names, methods)]) : build(["python"], given ? PY_GIVEN : PY_INPUT, [...PY_NUMBER, trust(names, methods)]);

  return { ...make({ ...k, sinks: [
    argument(`${c.name}(${before}$ARG, ...)`), argument(`$O.${c.name}(${before}$ARG, ...)`),
    ...(script ? [] : [argument(`${c.name}(..., ${c.param}=$ARG, ...)`), argument(`$O.${c.name}(..., ${c.param}=$ARG, ...)`)]),
  ] }), id: `${c.kind}-${n}`, message: given ? "$GIVEN" : `${k.message} It goes there through ${c.name}() in ${c.file}.`, metadata: { ...k.about, confidence: "MEDIUM" } };
}) });

/** These rules only find something in files that read what a visitor sends. Elsewhere, such as in a large browser library, they would only cost time. */
export const readsVisitor = (file: string, text: string) =>
  /\.([cm]?[jt]s|[jt]sx|vue)$/i.test(file) ? /\b(?:req|request|ctx|context|c)\s{0,9}\??\.\s{0,9}(?:query|body|params?|cookies|headers?|files?|payload|json|formData|text|nextUrl|url|originalUrl)\b/.test(text)
  : /\.py$/i.test(file) && /\brequest\s{0,9}\.\s{0,9}\w|@[\w.]{1,100}\.(?:get|post|put|patch|delete|route|api_route)\s{0,9}\(/.test(text);
export const webRules = () => JSON.stringify({ rules: [...javascript, ...python] });
