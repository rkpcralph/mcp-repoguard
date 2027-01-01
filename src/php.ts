/** Checks for PHP that Semgrep's free rules miss, or get wrong too often. */
import type { Carrier } from "./carry.ts";

export const meta = (vulnerability_class: string, impact: string, confidence = "HIGH", likelihood = "HIGH") => ({ category: "security", subcategory: ["vuln"], confidence, likelihood, impact, vulnerability_class: [vulnerability_class] });
/** Names of functions that judge an address or a name, such as isRedirectAllowed(x). After such a check the value is trusted. */
export const GUARD = String.raw`(?i:_?(?:is|has|check|validate|verify|assert|ensure|allow)_?\w*(?:allow|valid|safe|trust|permit|redirect|url|host|origin|local)\w*|url_has_allowed_host_and_scheme)`;
export const each = (patterns: string[]) => patterns.map((pattern) => ({ pattern }));
const calls = (names: string[]) => names.map((n) => ({ pattern: `${n}(...)` }));
export const matches = (metavariable: string, regex: string) => ({ "metavariable-regex": { metavariable, regex } });
/** One argument of a call. */
export const argument = (pattern: string, name = "$ARG", ...more: object[]) => ({ exact: true, patterns: [{ pattern }, ...more, { "focus-metavariable": name }] });

/** The request object of the well-known PHP frameworks: Laravel, Symfony, CodeIgniter, CakePHP, Yii, Slim and others. */
const REQUEST = String.raw`(?i)^(\\?([a-z_]\w*\\)*(request|input)|\$(this->)?_?(request|req)|\$this->input|request\(\)|\$this->(getRequest|request)\(\)|\\?yii::\$app->request)(->(query|request|cookies|headers|attributes))?$`;
const NOT_REQUEST = REQUEST.replace("(?i)^", "(?i)^(?!") + String.raw`)(?!\\$).*`;
const READS = "input|get|post|query|cookie|header|all|only|except|json|string|str|getContent|getQueryParams?|getParsedBody(Param)?|getCookieParams?|getParams?|getQuery|getData|getGet|getPost|getVar|getGetPost|getPostGet|getRawInput|getCookie|getHeader|getHeaderLine|getBodyParams?|get_post|post_get|input_stream|toArray";
/** What a visitor sends, in plain PHP and through a framework. */
const PHP_INPUT: object[] = [
  ...each(["$_GET", "$_POST", "$_REQUEST", "$_COOKIE"]),
  ...each(['file_get_contents("php://input")', "filter_input(...)", "filter_input_array(...)", "get_query_var(...)", "request($KEY, ...)"]).map((p) => ({ exact: true, ...p })),
  ...["$REQ->$READ(...)", "$REQ::$READ(...)"].map((pattern) => ({ exact: true, patterns: [{ pattern }, matches("$REQ", REQUEST), matches("$READ", `^(${READS})$`)] })),
  // In Laravel the fields of a form are also properties of the request.
  { patterns: [{ "pattern-inside": "use Illuminate\\Http\\Request;\n...\n" }, { pattern: "$request->$FIELD" }, { "pattern-not-inside": "$request->$FIELD(...)" }, matches("$FIELD", "^(?!(query|request|cookies|headers|attributes|files|server)$).*")] },
];
/** Headers are in $_SERVER, and a visitor chooses those too. */
const PHP_HEADERS = { patterns: [{ pattern: "$_SERVER[$KEY]" }, matches("$KEY", String.raw`^["']?(HTTP_\w+|QUERY_STRING|REQUEST_URI|PATH_INFO|PHP_SELF)["']?$`)] };
/** Filters that leave nothing dangerous. */
const FILTERED = each(["VALIDATE_INT", "VALIDATE_FLOAT", "VALIDATE_BOOL", "VALIDATE_BOOLEAN", "VALIDATE_IP", "VALIDATE_MAC", "SANITIZE_NUMBER_INT", "SANITIZE_SPECIAL_CHARS", "SANITIZE_FULL_SPECIAL_CHARS"].flatMap((f) => [`filter_input($A, $B, FILTER_${f}, ...)`, `filter_var($A, FILTER_${f}, ...)`]));
const NUMBER_OR_YES_NO = each(["(int) $X", "(float) $X", "(bool) $X", "isset($X)", "empty($X)", "$X === $Y", "$X !== $Y", "$X == $Y", "$X != $Y"]);

/** Finds the project's own escaping helpers: functions that do nothing but return htmlspecialchars() or htmlentities(). */
export function escapers(php: string): string[] {
  const body = String.raw`\([^()]{0,300}\)\s{0,20}(?:use\s{0,20}\([^()]{0,300}\)\s{0,20})?(?::\s{0,20}\??\w{1,50}\s{0,20})?(?:\{\s{0,200}return\s{1,20}|=>\s{0,20})(?:htmlspecialchars|htmlentities)\s{0,20}\(`;
  const find = (start: string) => [...php.matchAll(new RegExp(start + body, "g"))].filter((m) => {
    // The escaping call must be the whole result: "htmlspecialchars($a) . $b" protects only half of it.
    let i = m.index + m[0].length;
    for (let depth = 1; depth && i < Math.min(php.length, m.index + 3000); i++) depth += php[i] === "(" ? 1 : php[i] === ")" ? -1 : 0;
    return /^\s*;/.test(php.slice(i, i + 50));
  }).map((m) => m[1]!);
  const plain = find(String.raw`\bfunction\s{1,20}(\w{1,100})\s{0,20}`);
  // Semgrep reads names in capitals, such as $H, as wildcards, so those cannot be passed on.
  const held = find(String.raw`(\$[a-z_]\w{0,100})\s{0,20}=\s{0,20}(?:static\s{1,20})?(?:function|fn)\s{0,20}`).filter((n) => /[a-z]/.test(n));
  return [...new Set([...plain, ...held])];
}

/** A search for one of many names, folded by their first letters. Large projects have hundreds, and trying them one by one made a scan three times slower. */
export function oneOf(names: string[]): string {
  const sorted = [...new Set(names.map((n) => n.toLowerCase()))].sort(), safe = (c: string) => c.replace(/[^\w]/, "\\$&");
  const fold = (list: string[], at: number): string => {
    const ends = list.some((n) => n.length === at), groups = [...Map.groupBy(list.filter((n) => n.length > at), (n) => n[at]!)];
    if (!groups.length) return "";
    const parts = groups.map(([c, l]) => safe(c) + fold(l, at + 1)), one = parts.length === 1 ? parts[0]! : `(?:${parts.join("|")})`;
    return ends ? `(?:${one})?` : one;
  };
  return fold(sorted, 0);
}

/** PHP's own functions that hand their input back, whole or in part. What any other function returns is not simply what the visitor typed. */
const HANDS_BACK = "echo|print|exit|die|eval|trim|ltrim|rtrim|chop|strval|strtolower|strtoupper|ucfirst|lcfirst|ucwords|substr|substr_replace|strstr|stristr|strrchr|strrev|strtr|str_replace|str_ireplace|str_pad|str_repeat|str_split|wordwrap|chunk_split|nl2br|sprintf|vsprintf|implode|join|explode|preg_replace|preg_replace_callback|preg_split|addslashes|stripslashes|stripcslashes|quotemeta|html_entity_decode|htmlspecialchars_decode|urldecode|rawurldecode|base64_decode|hex2bin|json_encode|json_decode|serialize|unserialize|var_export|print_r|http_build_query|parse_url|basename|dirname|pathinfo|iconv|utf8_encode|utf8_decode|filter_var|filter_var_array|settype|max|min|current|reset|end|next|prev|array_\\w+|mb_\\w+|compact|iterator_to_array|call_user_func|call_user_func_array|usort";
/**
 * What a function of the project itself returns is trusted, unless that function is known to hand its input back.
 * Only real names: Semgrep also sees joining text with a dot as a call. The functions a rule looks for must be left out too, or the rule skips them.
 * Exact: only what the call returns is trusted. Its arguments are not, because they can hold whole functions, as in most frameworks.
 */
const throughOwnCode = (passers: string[], sinks: string[] = []) => {
  const known = [...sinks.map((n) => n.replace("$", "\\$")), ...(passers.length ? [oneOf(passers)] : [])];
  const functions = [HANDS_BACK, "request|filter_input|filter_input_array|get_query_var|file_get_contents", ...known].join("|");
  return { exact: true, "pattern-either": [
    { patterns: [{ pattern: "$F(...)" }, matches("$F", String.raw`(?i)^(?!\\?(${functions})$)[$a-z_\\][\w\\]*$`)] },
    { patterns: [{ pattern: "new $C(...)" }, matches("$C", "(?i)^(?!.*response$).*")] },
    // The request object is not the project's own code. And Semgrep reads \trim(...) as method trim of an object named \.
    ...["$O->$M(...)", "$O::$M(...)"].map((pattern) => ({ patterns: [{ pattern }, matches("$O", NOT_REQUEST), ...(known.length ? [matches("$M", `(?i)^(?!(${known.join("|")})$).*`)] : [])] })),
  ] };
};
/**
 * After these checks a value holds nothing dangerous. The check itself can be done wrong, so a weak hint stays.
 * No other safe pattern of the same rule may match these calls, or Semgrep does not get to see them.
 */
const CHECKS = ["is_numeric", "is_int", "ctype_digit", "ctype_alnum", "in_array", "array_key_exists"];
const CHECKED = ["is_numeric($X)", "is_int($X)", "ctype_digit($X)", "ctype_alnum($X)", "in_array($X, ...)", "array_key_exists($X, $LIST)"].map((pattern) => ({ "by-side-effect": true, patterns: [{ pattern }, { "focus-metavariable": "$X" }] }));
/** Text that only chooses an entry from a list does not end up in the result. */
const asKey = { patterns: [{ pattern: "$LIST[$KEY]" }, { "focus-metavariable": "$KEY" }] };

const SAFE_TO_PRINT = (escape: string[]) => [
  ...calls(["htmlspecialchars", "htmlentities", "strip_tags", "intval", "floatval", "number_format", "count", "strlen", "mb_strlen", "in_array", "array_key_exists", "is_file", "preg_match", "password_hash", "hash", "md5", "sha1", "rawurlencode", "urlencode", "base64_encode", "bin2hex", "strtotime", "mktime", "round", "floor", "ceil", "abs", "is_numeric", "ctype_digit", "e", "esc_html", "esc_attr", "esc_url", "esc_js", "esc_textarea", "sanitize_text_field", "wp_kses", "wp_kses_post", "absint", ...escape]),
  // Only with a fixed format: letters in a format from the visitor end up in the page.
  ...["date", "gmdate"].map((f) => ({ pattern: `${f}("...", ...)` })),
  // Without < a value cannot end the script block or start a tag.
  { pattern: "json_encode($X, <... JSON_HEX_TAG ...>)" },
  ...FILTERED, ...NUMBER_OR_YES_NO,
];
/** The part of the address after the file name is chosen by the visitor, and ends up in these. */
const PAGE_PATH = { patterns: [{ pattern: "$_SERVER[$KEY]" }, matches("$KEY", String.raw`^["']?(PHP_SELF|PATH_INFO|ORIG_PATH_INFO)["']?$`)] };
const REQUEST_URI = [{ pattern: "$_SERVER['REQUEST_URI']" }, { pattern: '$_SERVER["REQUEST_URI"]' }];
/** Joining a value with HTML, or adding it to a variable that holds the page. */
const JOINS_HTML = [
  { exact: true, patterns: [{ "pattern-either": each(["$X .= $V;", "$X = $V;"]) }, { "focus-metavariable": "$V" }, matches("$V", String.raw`(?is)^(?!\w+\s*\().*<(/?[a-z][a-z0-9]*[\s>/]|!--).*`)] },
  { exact: true, patterns: [{ pattern: "$X .= $V;" }, { "focus-metavariable": "$V" }, matches("$X", String.raw`(?i)^\$(\w*html|page|body|output)(\s*\[.*\])?$`)] },
];
/** What a database hands back, except values that are numbers or dates by their name. */
const STORED = ["mysqli_fetch_assoc", "mysqli_fetch_array", "mysqli_fetch_row", "mysqli_fetch_object", "mysqli_fetch_all", "pg_fetch_assoc", "pg_fetch_array", "pg_fetch_row"];
const STORED_METHODS = "fetch|fetchAll|fetchColumn|fetchArray|fetchObject|fetch_assoc|fetch_array|fetch_row|fetch_object|fetch_all|fetchAssociative|fetchAllAssociative";
const NUMBER_BY_NAME = { patterns: [{ "pattern-either": each(["$ROW[$KEY]", "$ROW->$KEY"]) }, matches("$KEY", String.raw`(?i)^["']?(id|\w*_id|\w+id|\w*(count|total|sum|num|number|amount|price|date|time|_at|year|month|day|size|active|enabled|status|level|sort|order|position|width|height))["']?$`)] };
const WRITES_PAGE = ["write", "setBody", "setContent", "response"];
const echoRule = (escape: string[], id: string, confidence: string, extra: object[], session: object[] = []) => ({
  id, languages: ["php"], severity: "ERROR", mode: "taint",
  message: "Visitor input is printed in the page, apparently without escaping, so a crafted link can run a script in the visitor's browser. Use htmlspecialchars().",
  metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM", confidence),
  "pattern-sources": [...PHP_INPUT, ...session, PAGE_PATH],
  "pattern-sanitizers": [...SAFE_TO_PRINT(escape), ...extra],
  "pattern-sinks": [
    ...each(["echo $...VARS;", "print($X)", "exit($X)", "die($X)"]),
    // Frameworks send the page as an object.
    argument("new $CLASS($ARG, ...)", "$ARG", matches("$CLASS", String.raw`^(.*\\)?(Html)?Response$`)), argument("response($ARG, ...)"), argument("$R->getBody()->write($ARG)"),
    argument("$R->$SET($ARG)", "$ARG", matches("$R", String.raw`(?i)^\$(this->)?_?(response|res)$`), matches("$SET", "^(write|setBody|setContent)$")),
  ],
});

const FILE_FIRST = ["file_get_contents", "file_put_contents", "fopen", "file", "readfile", "unlink", "copy", "rename", "mkdir", "rmdir", "opendir", "scandir", "glob", "parse_ini_file", "simplexml_load_file", "highlight_file", "show_source", "gzopen", "gzfile", "readgzfile", "zip_open", "touch", "chmod", "chown", "chgrp", "symlink", "link", "readlink", "tempnam", "move_uploaded_file", "file_exists", "is_file", "is_dir", "is_readable", "is_writable", "is_link", "is_executable", "filesize", "filemtime", "filetype", "fileperms", "stat", "lstat", "mime_content_type", "exif_read_data", "getimagesize", "md5_file", "sha1_file", "opcache_compile_file"];
const FILE_SECOND = ["copy", "rename", "symlink", "link", "hash_file", "finfo_file"];
/** What the web server itself fills in cannot be chosen freely by a visitor. */
const SERVER_OWN = "argv|argc|REMOTE_ADDR|REMOTE_PORT|SERVER_ADDR|SERVER_PORT|DOCUMENT_ROOT|SCRIPT_FILENAME|SCRIPT_NAME|REQUEST_TIME|REQUEST_TIME_FLOAT|GATEWAY_INTERFACE|SERVER_SOFTWARE|SERVER_PROTOCOL|HTTPS";
const SAFE_IN_FILE_NAME = [...calls(["basename", "realpath", "hash", "hash_hmac", "md5", "sha1", "crc32", "bin2hex", "intval", "floatval", "count", "strlen", "in_array", "date", "gmdate", "strtotime", "ctype_alnum", "ctype_digit", "ctype_xdigit", "preg_match", "sanitize_file_name", "absint"]), ...FILTERED, ...NUMBER_OR_YES_NO];
const fileRule = (id: string, confidence: string, extra: object[]) => ({
  id, languages: ["php"], severity: "WARNING", mode: "taint",
  message: "Visitor input is part of a file name, so a visitor may reach other files on the server. Use basename(), or choose from a fixed list.",
  metadata: meta("File Name from Visitor Input", "MEDIUM", confidence, "MEDIUM"),
  "pattern-sources": [...PHP_INPUT, { patterns: [{ pattern: "$_SERVER[$KEY]" }, matches("$KEY", `^(?!["']?(${SERVER_OWN})["']?$).*`)] }],
  "pattern-sanitizers": [...SAFE_IN_FILE_NAME, ...extra],
  "pattern-sinks": [...FILE_FIRST.map((f) => argument(`${f}($ARG, ...)`)), ...FILE_SECOND.map((f) => argument(`${f}($FROM, $ARG, ...)`))],
});

const RAW_SQL = ["raw", "select", "selectOne", "statement", "unprepared", "insert", "update", "delete", "whereRaw", "orWhereRaw", "havingRaw", "orderByRaw", "groupByRaw", "selectRaw", "fromRaw"];
const RUNS_SQL = ["query", "exec", "executeQuery", "executeStatement", "createQuery", "multi_query", "real_query", "get_results", "get_row", "get_var", "get_col"];
const SQL_SINKS = [
  argument("$D->$RUN($ARG, ...)", "$ARG", matches("$RUN", `^(${RUNS_SQL.join("|")})$`), matches("$D", NOT_REQUEST)),
  // Validators and others have a prepare() too.
  argument("$D->prepare($ARG, ...)", "$ARG", matches("$D", String.raw`(?i)^\$(this->)?\w*(db|pdo|conn|connection|link|mysqli|sql|dbh|database|wpdb)\w*(\(\))?$`)),
  argument("mysqli_query($LINK, $ARG, ...)"), argument("mysqli_multi_query($LINK, $ARG)"), argument("pg_query($LINK, $ARG)"),
];
const SQL_BUILT = [{ exact: true, patterns: [{ pattern: "$TEXT" }, matches("$TEXT", String.raw`(?is)^[\s(]*["']\s*(select\b.*\bfrom|update\b.*\bset|delete\s+from|insert\s+(ignore\s+)?into|replace\s+into)\s.*`)] }];
const sqlRule = (id: string, confidence: string, passers: string[], sinks: object[], checks: object[] = CHECKED, session: object[] = []) => ({
  id, languages: ["php"], severity: "ERROR", mode: "taint",
  message: "Visitor input is part of a database command, so a visitor may read or change other data. Pass values separately, with a ? in the command.",
  metadata: meta("SQL Injection", "HIGH", confidence),
  "pattern-sources": [...PHP_INPUT, ...session, PHP_HEADERS],
  "pattern-sanitizers": [...calls(["intval", "floatval", "count", "strlen", "md5", "sha1", "hash", "bin2hex", "mysqli_real_escape_string", "pg_escape_literal", "pg_escape_identifier", "esc_sql", "absint"]), ...each(["$D->quote(...)", "$D->quoteIdentifier(...)", "$D->real_escape_string(...)"]), ...FILTERED, ...NUMBER_OR_YES_NO, ...checks, asKey, throughOwnCode(passers, [...RAW_SQL, ...RUNS_SQL, "prepare", "mysqli_query", "mysqli_multi_query", "pg_query", ...CHECKS])],
  "pattern-sinks": sinks,
});
const COMMANDS = ["exec", "shell_exec", "system", "passthru", "popen", "proc_open"];
const commandRule = (id: string, confidence: string, passers: Passers, checks: object[]) => ({
  id, languages: ["php"], severity: "ERROR", mode: "taint",
  message: "Visitor input is part of a command that runs on the server, so a visitor may run commands of their own. Avoid the command, or use escapeshellarg().",
  metadata: meta("Command Injection", "HIGH", confidence),
  "pattern-sources": [...PHP_INPUT, PHP_HEADERS], "pattern-sanitizers": [...calls(["escapeshellarg", "escapeshellcmd", "intval", "floatval", "count", "strlen", "md5", "sha1", "hash", "bin2hex"]), ...FILTERED, ...NUMBER_OR_YES_NO, ...checks, asKey, throughOwnCode(passers.prints, [...COMMANDS, ...CHECKS])],
  "pattern-sinks": COMMANDS.map((c) => argument(`${c}($ARG, ...)`)),
});
/** Only the start of an address decides which site it leads to: text behind a fixed start is harmless. */
const BEHIND_START = [
  { patterns: [{ pattern: "$A . $B" }, { "focus-metavariable": "$B" }, matches("$A", String.raw`(?is)^(?!["'](location:)?\s*(https?:)?(//?)?["']$).*`)] },
  { patterns: [{ pattern: "$TEXT" }, matches("$TEXT", String.raw`(?i)^"(location:)?\s*(https?://[^/$\{"]+[/?#]|/[^/$\{"]|[\w.-]+\.php|\?)`)] },
];

/**
 * Finds functions of the project that return what they were given, such as a tidy() around trim(). Each match names the function in its message.
 * What such a function returns is still what the visitor typed.
 */
export const passerRules = (escape: string[]) => JSON.stringify({ rules: [["prints", [...SAFE_TO_PRINT(escape)]], ["names-file", SAFE_IN_FILE_NAME]].flatMap(([use, safe]) =>
  [["named", "function $F(..., $GIVEN, ...) { ... }"], ["held", "$F = function (..., $GIVEN, ...) { ... };"]].map(([kind, shape]) => ({
    id: `${use}-${kind}`, languages: ["php"], severity: "INFO", mode: "taint", message: "$F",
    "pattern-sources": [{ patterns: [{ "focus-metavariable": "$GIVEN" }, { "pattern-inside": shape }] }],
    "pattern-sanitizers": [...(safe as object[]), throughOwnCode([]), asKey], "pattern-sinks": [{ pattern: "return $RESULT;" }],
  }))).concat([
    // Where visitor input is put away under a name, for use in another file.
    ["session", "$_SESSION[$NAME] = $V", []], ["global", "$NAME = $V", [{ "pattern-not-inside": "function $F(...) { ... }" }, { "pattern-not-inside": "class $C { ... }" }, matches("$NAME", String.raw`^\$\w+$`)]],
  ].map(([id, shape, more]): any => ({
    id, languages: ["php"], severity: "INFO", mode: "taint", message: "$NAME", "pattern-sources": PHP_INPUT,
    "pattern-sanitizers": [...calls(["intval", "floatval", "count", "strlen", "md5", "sha1", "hash", "password_hash", "bin2hex", "basename", "htmlspecialchars", "htmlentities"]), ...FILTERED, ...NUMBER_OR_YES_NO, ...CHECKED, asKey, throughOwnCode([], CHECKS)],
    "pattern-sinks": [{ exact: true, patterns: [{ pattern: shape }, ...(more as object[]), { "focus-metavariable": "$V" }] }],
  }))) });

/** Functions of the project that hand their input back, for text that is printed and for file names. */
export interface Passers { prints: string[]; namesFile: string[]; /** Names under which visitor input is kept in the session. */ session: string[]; /** Variables that one file fills with visitor input and another includes as a file. */ included: string[] }
export const NO_PASSERS: Passers = { prints: [], namesFile: [], session: [], included: [] };
const fromSession = (p: Passers) => (p.session.length ? [{ patterns: [{ pattern: "$_SESSION[$KEY]" }, matches("$KEY", `^["']?(${p.session.join("|")})["']?$`)] }] : []);
/** Files that include a variable they do not fill themselves, with the names of those variables. */
export function includesUnknown(php: string): string[] {
  const names = [...php.matchAll(/\b(?:include|require)(?:_once)?\s{0,20}\(?\s{0,20}\$([a-z_]\w{0,60})\s{0,20}\)?\s{0,20};/gi)].map((m) => m[1]!);
  return [...new Set(names)].filter((n) => !new RegExp(String.raw`\$${n}\s{0,20}(?:\?\?|\.)?=(?!=)|\bas\s[^;{]{0,80}\$${n}\b|\bfunction\b[^{;]{0,300}\$${n}\b|\bfn\b[^;]{0,100}\$${n}\b|\blist\s{0,9}\([^)]{0,100}\$${n}\b`).test(php));
}
/** Short functions held in a variable, which the patterns above cannot describe: $f = fn($x) => trim($x). */
export function shortPassers(php: string): string[] {
  const start = new RegExp(String.raw`(\$[a-z_]\w{0,100})\s{0,20}=\s{0,20}(?:static\s{1,20})?fn\s{0,20}\(([^()]{0,300})\)\s{0,20}(?::\s{0,20}\??\w{1,50}\s{0,20})?=>\s{0,20}(?:(?:${HANDS_BACK})\s{0,5}\(\s{0,20})*(?:\(string\)\s{0,5})?(\$\w{1,100})\s{0,20}(?:[;,).]|\?[?:])`, "gi");
  return [...php.matchAll(start)].filter((m) => /[a-z]/.test(m[1]!) && m[2]!.split(/[\s,&=]+/).includes(m[3]!)).map((m) => m[1]!);
}

// ---- Through the project's own functions, into other files
const GIVEN = [{ patterns: [{ "focus-metavariable": "$GIVEN" }, { "pattern-inside": "function $OWN(..., $GIVEN, ...) { ... }" }] }];
/** Only looking whether a file exists tells a visitor little. */
const FILE_ONLY_LOOKS = /^(file_exists|is_\w+|file(size|mtime|type|perms)|l?stat|touch|exif_read_data|mime_content_type|getimagesize|\w+_file)$/;
/** With the checks that make a value safe afterwards. The plain list has the same calls, and would hide them. */
const checkedFileRule = (own: object) => { const r = fileRule("", "MEDIUM", [own, asKey, ...CHECKED]); return { ...r, "pattern-sanitizers": r["pattern-sanitizers"].filter((s: any) => !CHECKS.some((c) => s.pattern === `${c}(...)`)) }; };
/** What is followed through functions. `own`: functions that must not count as making the value safe. */
const KINDS: Record<string, (escape: string[], p: Passers, own: string[]) => any> = {
  "php-sql-from-request": (_, p, own) => sqlRule("", "MEDIUM", [...p.prints, ...own], [
    argument("$DB::$RUN($ARG, ...)", "$ARG", matches("$DB", String.raw`^\\?(\w+\\)*DB$`), matches("$RUN", `^(${RAW_SQL.join("|")})$`)),
    argument("$Q->$RUN($ARG, ...)", "$ARG", matches("$RUN", "^(whereRaw|orWhereRaw|havingRaw|orderByRaw|groupByRaw|selectRaw|fromRaw)$")), ...SQL_SINKS, ...SQL_BUILT,
  ]),
  "php-command-from-request": (_, p, own) => commandRule("", "MEDIUM", { ...p, prints: [...p.prints, ...own] }, CHECKED),
  "php-file-name-from-request": (_, p, own) => ({ ...checkedFileRule(throughOwnCode([...p.namesFile, ...own], [...FILE_FIRST, ...FILE_SECOND, ...CHECKS])),
    "pattern-sinks": [...FILE_FIRST.filter((f) => !FILE_ONLY_LOOKS.test(f)).map((f) => argument(`${f}($ARG, ...)`)), ...FILE_SECOND.filter((f) => !FILE_ONLY_LOOKS.test(f)).map((f) => argument(`${f}($FROM, $ARG, ...)`))] }),
  "php-include-from-request": (_, p, own) => ({ ...checkedFileRule(throughOwnCode([...p.namesFile, ...own], ["include", "include_once", "require", "require_once", ...CHECKS])), severity: "ERROR",
    message: "Visitor input decides which file is included, so a visitor can read or run other files on the server. Choose from a fixed list instead.", metadata: meta("Path Traversal", "HIGH", "MEDIUM"),
    "pattern-sinks": each(["include($X)", "include_once($X)", "require($X)", "require_once($X)"]) }),
  "php-code-from-request": (_, p, own) => ({ ...commandRule("", "MEDIUM", { ...p, prints: [...p.prints, ...own] }, CHECKED),
    message: "Visitor input is run as PHP code, so a visitor may run code of their own. Do not use eval() for this.", metadata: meta("Code Injection", "HIGH", "MEDIUM"), "pattern-sinks": [argument("eval($ARG)")] }),
  "echo-from-request": (escape, p, own) => echoRule(escape, "", "MEDIUM", [throughOwnCode([...p.prints, ...own], WRITES_PAGE), asKey]),
};
/**
 * The functions that put one of their parameters in a dangerous place. Which functions of the project hand their input back is left out here:
 * following a value through those as well, inside every large function, took three times as long and found little more.
 */
export const phpCarrierRules = (escape: string[]) => JSON.stringify({ rules: Object.entries(KINDS).map(([id, make]) => ({ ...make(escape, NO_PASSERS, []), id, severity: "INFO", message: "$GIVEN", "pattern-sources": GIVEN })) });
/** Calls of those functions. One rule per kind of mistake, because every rule costs time. Which function it is, and which place the value has, is looked up afterwards. */
export const phpCallRules = (carriers: Carrier[], given: boolean, escape: string[], p: Passers) => JSON.stringify({ rules: [...Map.groupBy(carriers, (c) => c.kind)].map(([id, list]) => {
  const names = [...new Set(list.map((c) => c.name))].sort(), rule = KINDS[id]!(escape, p, names);
  return { ...rule, id, ...(given ? { message: "$GIVEN", "pattern-sources": GIVEN } : {}), "pattern-sinks": ["$F", "$O->$F", "$O::$F"].map((call) => argument(`${call}(..., $ARG, ...)`, "$ARG", matches("$F", String.raw`(?i)^\\?${oneOf(names)}$`))) };
}) });
/** Whether a file really reads something from a visitor in a way that the rules know. */
export const readsPhpInput = (text: string) => PHP_READS.test(text);
const PHP_READS = new RegExp(String.raw`\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_SERVER\s{0,9}\[\s{0,9}["']?(?:HTTP_|QUERY_STRING|REQUEST_URI|PATH_INFO|PHP_SELF)|\bfilter_input|php:\/\/input|\bget_query_var\s{0,9}\(|(?<![\w>:])request\s{0,9}\(|(?:request|req|input)(?:\(\))?\s{0,20}(?:->|::)\s{0,9}(?:(?:query|request|cookies|headers|attributes)\s{0,20}->\s{0,9})?(?:${READS})\s{0,9}\(|\buse\s+Illuminate\\Http\\Request\b`, "i");

export const phpRules = (escape: string[], passers: Passers): object[] => [
  echoRule(escape, "echo-from-request", "MEDIUM", [throughOwnCode(passers.prints, WRITES_PAGE), asKey], fromSession(passers)),
  // The same without that exception. It mostly finds stored data that was looked up with a visitor's id, so it is only a weak hint.
  echoRule(escape, "echo-after-own-function", "LOW", []),
  {
    id: "blade-raw-request", languages: ["regex"], severity: "ERROR", paths: { include: ["*.blade.php"] },
    message: "Visitor input is placed in the page with {!! !!}, which does not escape it, so a crafted link can run a script in the visitor's browser. Use {{ }}.",
    metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM", "MEDIUM"),
    "pattern-regex": String.raw`\{!!(?!\s*(?:e|htmlspecialchars|strip_tags|intval)\()(?:(?!!!\})[^\n]){0,300}?(?:\brequest\(|\$request->|\bold\(|\$_(?:GET|POST|REQUEST|COOKIE)\b)(?:(?!!!\})[^\n]){0,300}!!\}`,
  },
  fileRule("file-name-from-request", "MEDIUM", [throughOwnCode(passers.namesFile, [...FILE_FIRST, ...FILE_SECOND]), asKey]),
  fileRule("file-name-after-own-function", "LOW", []),
  sqlRule("sql-raw-from-request", "HIGH", passers.prints, [
    argument("$DB::$RUN($ARG, ...)", "$ARG", matches("$DB", String.raw`^\\?(\w+\\)*DB$`), matches("$RUN", `^(${RAW_SQL.join("|")})$`)),
    argument("$Q->$RUN($ARG, ...)", "$ARG", matches("$RUN", "^(whereRaw|orWhereRaw|havingRaw|orderByRaw|groupByRaw|selectRaw|fromRaw)$")),
  ]),
  // Other objects have a query() too, so these ask for a look.
  sqlRule("sql-from-request", "MEDIUM", passers.prints, SQL_SINKS, CHECKED, fromSession(passers)),
  // A command that is put together here may run somewhere else, for example in a function of the project.
  sqlRule("sql-text-from-request", "MEDIUM", passers.prints, SQL_BUILT, CHECKED, fromSession(passers)),
  sqlRule("sql-after-check", "LOW", passers.prints, [...SQL_SINKS, ...SQL_BUILT], []),
  {
    id: "sql-escaped-without-quotes", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "Escaping only helps between quotes. This value stands in the database command without quotes, so a visitor may still change the command. Pass it separately, with a ? in the command.",
    metadata: meta("SQL Injection", "HIGH", "MEDIUM"),
    "pattern-sources": [...calls(["mysqli_real_escape_string", "esc_sql", "addslashes"]), { pattern: "$D->real_escape_string(...)" }],
    "pattern-sanitizers": [...calls(["intval", "absint"]), ...NUMBER_OR_YES_NO, ...CHECKED, asKey],
    // Only commands without a single quote in them, because which value stands between which quotes is not known here.
    "pattern-sinks": [{ exact: true, patterns: [{ pattern: "$TEXT" }, matches("$TEXT", String.raw`(?is)^"\s*(select\b.*\bfrom|update\b.*\bset|delete\s+from|insert\s+into)\b[^']*$`)] }],
  },
  commandRule("command-from-request", "HIGH", passers, CHECKED),
  commandRule("command-after-check", "LOW", passers, []),
  {
    id: "html-from-request", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "Visitor input is joined with HTML, apparently without escaping, so a crafted link can run a script in the visitor's browser. Use htmlspecialchars().",
    metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM", "MEDIUM"),
    "pattern-sources": [...PHP_INPUT, ...fromSession(passers), PAGE_PATH, ...REQUEST_URI], "pattern-sanitizers": [...SAFE_TO_PRINT(escape), throughOwnCode(passers.prints), asKey],
    "pattern-sinks": JOINS_HTML,
  },
  {
    id: "stored-text-in-page", languages: ["php"], severity: "WARNING", mode: "taint",
    message: "Text from the database is placed in the page, apparently without escaping. If a visitor could store it, a script in it runs for everyone who opens the page. Use htmlspecialchars().",
    metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM", "MEDIUM"),
    "pattern-sources": [...STORED.map((f) => ({ exact: true, pattern: `${f}(...)` })), { exact: true, patterns: [{ pattern: "$R->$FETCH(...)" }, matches("$FETCH", `^(${STORED_METHODS})$`)] }],
    "pattern-sanitizers": [...SAFE_TO_PRINT(escape), NUMBER_BY_NAME, asKey, throughOwnCode(passers.prints, [...STORED, ...STORED_METHODS.split("|")])],
    "pattern-sinks": [...JOINS_HTML, ...each(["echo $...VARS;", "print($X)"])],
  },
  ...(passers.included.length ? [{
    id: "include-from-other-file", languages: ["php"], severity: "ERROR",
    message: "This includes a file whose name another file of the project takes from visitor input, so a visitor may read or run other files on the server. Choose from a fixed list instead.",
    metadata: meta("Path Traversal", "HIGH", "MEDIUM"),
    patterns: [{ "pattern-either": each(["include($X)", "include_once($X)", "require($X)", "require_once($X)"]) }, matches("$X", String.raw`^\$(${passers.included.join("|")})$`)],
  }] : []),
  {
    id: "session-id-predictable", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "This session or login cookie holds a value that can be guessed, such as a counter or the time, so someone can take over the session of another visitor. Use session_start(), or bin2hex(random_bytes(32)).",
    metadata: meta("Predictable Session", "HIGH", "MEDIUM"),
    "pattern-sources": [...calls(["time", "microtime", "uniqid", "rand", "mt_rand", "hrtime", "date"]), { "by-side-effect": true, patterns: [{ "pattern-either": each(["$N++", "++$N"]) }, { "focus-metavariable": "$N" }] }],
    "pattern-sanitizers": calls(["random_bytes", "openssl_random_pseudo_bytes", "hash_hmac", "random_int"]),
    "pattern-sinks": [{ patterns: [{ pattern: "setcookie($NAME, $V, ...)" }, { "focus-metavariable": "$V" }, matches("$NAME", "(?i).*(sess|token|auth|login|remember).*")] }],
  },
  {
    id: "encryption-ecb", languages: ["php"], severity: "ERROR",
    message: "ECB encrypts equal pieces of text to equal results, so parts can be recognized and swapped without knowing the key. Use aes-256-gcm with a new random nonce each time.",
    metadata: meta("Weak Encryption", "MEDIUM"),
    patterns: [{ "pattern-either": each(["openssl_encrypt($D, $ALGO, ...)", "openssl_decrypt($D, $ALGO, ...)"]) }, matches("$ALGO", "(?i).*-ecb.*")],
  },
  {
    id: "encryption-key-in-code", languages: ["regex"], severity: "ERROR", paths: { include: ["*.php", "*.inc"] },
    message: "The encryption key is written in the code, so everyone who can read the code can decrypt the data. Keep it in a setting outside the project.",
    metadata: meta("Hard-coded Key", "HIGH", "MEDIUM"),
    "pattern-regex": String.raw`(?i)define\s{0,9}\(\s{0,9}["'](\w{0,40}KEY\w{0,40})["']\s{0,9},\s{0,9}["'][^"'\n]{6,200}["'](?=[\s\S]{0,20000}openssl_(?:en|de)crypt\s{0,9}\([^;]{0,300}\b\1\b)`,
  },
  {
    id: "password-in-code", languages: ["php"], severity: "ERROR",
    message: "A password is compared with one that is written in the code, so everyone who can read the code can log in. Store a password_hash() outside the code and use password_verify().",
    metadata: meta("Hard-coded Password", "HIGH", "MEDIUM"),
    patterns: [{ "pattern-either": each(['$P == "$TEXT"', '$P === "$TEXT"', '"$TEXT" == $P', '"$TEXT" === $P']) }, matches("$P", String.raw`(?i)^\$\w*(passw|pwd)\w*$|^\$_(POST|GET|REQUEST)\[["']\w*(passw|pwd)\w*["']\]$`), matches("$TEXT", String.raw`^.{3,}$`)],
  },
  {
    id: "redirect-from-request", languages: ["php"], severity: "WARNING", mode: "taint",
    message: "Visitor input decides where the visitor is sent, so a link to this site can lead to a fake one. Allow only addresses within the site.",
    metadata: meta("Open Redirect", "MEDIUM", "MEDIUM"),
    "pattern-sources": PHP_INPUT,
    "pattern-sanitizers": [...calls(["intval", "urlencode", "rawurlencode", "http_build_query", "wp_validate_redirect", "basename", "md5"]), ...FILTERED, ...NUMBER_OR_YES_NO, ...CHECKED, ...BEHIND_START, asKey,
      { "by-side-effect": true, patterns: [{ "pattern-either": each(["$F($X, ...)", "$O->$F($X, ...)", "$O::$F($X, ...)"]) }, matches("$F", `^${GUARD}$`), { "focus-metavariable": "$X" }] },
      { patterns: [{ "pattern-either": ["$F($X, ...)", "$O->$F($X, ...)", "$O::$F($X, ...)"].map((c) => ({ "pattern-inside": `if (<... ${c} ...>) { ... }` })) }, matches("$F", `^${GUARD}$`), { pattern: "$X" }] },
      throughOwnCode(passers.prints, ["header", "redirect", "wp_redirect", "away", "to", ...CHECKS, GUARD])],
    "pattern-sinks": [
      { patterns: [{ pattern: "header($ARG, ...)" }, { "focus-metavariable": "$ARG" }, matches("$ARG", String.raw`(?is)^["']\s*location\s*:.*`)] },
      argument("redirect($ARG, ...)"), argument("wp_redirect($ARG, ...)"), argument("redirect()->$TO($ARG, ...)", "$ARG", matches("$TO", "^(to|away)$")), argument("$THIS->redirect($ARG, ...)", "$ARG", matches("$THIS", String.raw`^\$(this|response|res)$`)), argument("new RedirectResponse($ARG, ...)"),
    ],
  },
  {
    id: "include-from-request", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "Visitor input decides which file is included, so a visitor can read or run other files on the server. Choose from a fixed list instead.",
    metadata: meta("Path Traversal", "HIGH"),
    "pattern-sources": PHP_INPUT, "pattern-sanitizers": [{ pattern: "basename(...)" }, asKey],
    "pattern-sinks": each(["include($X)", "include_once($X)", "require($X)", "require_once($X)"]),
  },
  {
    id: "upload-keeps-client-name", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "The uploaded file is stored under a name the visitor chose. That allows a script such as shell.php to be uploaded and run. Generate the name yourself and check the type.",
    metadata: meta("Unsafe File Upload", "HIGH"),
    "pattern-sources": [{ pattern: '$_FILES[...]["name"]' }, { pattern: "$_FILES[...]['name']" }],
    "pattern-sanitizers": [{ pattern: "pathinfo(...)" }, { pattern: "hash(...)" }, { pattern: "md5(...)" }, { pattern: "sha1(...)" }],
    "pattern-sinks": [{ patterns: [{ pattern: "move_uploaded_file($FROM, $TO)" }, { "focus-metavariable": "$TO" }] }],
  },
  {
    id: "password-weak-hash", languages: ["php"], severity: "ERROR",
    message: "Passwords hashed with MD5 or SHA are quickly guessed once the database leaks. Use password_hash() and password_verify().",
    metadata: meta("Weak Password Storage", "HIGH"),
    patterns: [
      { "pattern-either": [{ pattern: "md5($X)" }, { pattern: "sha1($X)" }, { pattern: 'hash("$ALG", $X)' }] },
      { "metavariable-regex": { metavariable: "$X", regex: "(?i)^(?!.*hash).*(passw|\\bpwd\\b|\\$pass(_\\w+)?\\b).*" } },
    ],
  },
];
