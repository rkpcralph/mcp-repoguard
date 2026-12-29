/** Checks for PHP that Semgrep's free rules miss, or get wrong too often. */
export const meta = (vulnerability_class: string, impact: string, confidence = "HIGH", likelihood = "HIGH") => ({ category: "security", subcategory: ["vuln"], confidence, likelihood, impact, vulnerability_class: [vulnerability_class] });
const each = (patterns: string[]) => patterns.map((pattern) => ({ pattern }));
const calls = (names: string[]) => names.map((n) => ({ pattern: `${n}(...)` }));
const matches = (metavariable: string, regex: string) => ({ "metavariable-regex": { metavariable, regex } });
/** One argument of a call. */
const argument = (pattern: string, name = "$ARG", ...more: object[]) => ({ exact: true, patterns: [{ pattern }, ...more, { "focus-metavariable": name }] });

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

/** PHP's own functions that hand their input back, whole or in part. What any other function returns is not simply what the visitor typed. */
const HANDS_BACK = "echo|print|exit|die|eval|trim|ltrim|rtrim|chop|strval|strtolower|strtoupper|ucfirst|lcfirst|ucwords|substr|substr_replace|strstr|stristr|strrchr|strrev|strtr|str_replace|str_ireplace|str_pad|str_repeat|str_split|wordwrap|chunk_split|nl2br|sprintf|vsprintf|implode|join|explode|preg_replace|preg_replace_callback|preg_split|addslashes|stripslashes|stripcslashes|quotemeta|html_entity_decode|htmlspecialchars_decode|urldecode|rawurldecode|base64_decode|hex2bin|json_encode|json_decode|serialize|unserialize|var_export|print_r|http_build_query|parse_url|basename|dirname|pathinfo|iconv|utf8_encode|utf8_decode|filter_var|filter_var_array|settype|max|min|current|reset|end|next|prev|array_\\w+|mb_\\w+|compact|iterator_to_array|call_user_func|call_user_func_array|usort";
/**
 * What a function of the project itself returns is trusted, unless that function is known to hand its input back.
 * Only real names: Semgrep also sees joining text with a dot as a call. The functions a rule looks for must be left out too, or the rule skips them.
 * Exact: only what the call returns is trusted. Its arguments are not, because they can hold whole functions, as in most frameworks.
 */
const throughOwnCode = (passers: string[], sinks: string[] = []) => {
  const known = [...passers, ...sinks].map((n) => n.replace("$", "\\$"));
  const functions = [HANDS_BACK, "request|filter_input|filter_input_array|get_query_var|file_get_contents", ...known].join("|");
  return { exact: true, "pattern-either": [
    { patterns: [{ pattern: "$F(...)" }, matches("$F", String.raw`(?i)^(?!\\?(${functions})$)[$a-z_\\][\w\\]*$`)] },
    { patterns: [{ pattern: "new $C(...)" }, matches("$C", "(?i)^(?!.*response$).*")] },
    // The request object is not the project's own code. And Semgrep reads \trim(...) as method trim of an object named \.
    ...["$O->$M(...)", "$O::$M(...)"].map((pattern) => ({ patterns: [{ pattern }, matches("$O", NOT_REQUEST), ...(known.length ? [matches("$M", `(?i)^(?!(${known.join("|")})$).*`)] : [])] })),
  ] };
};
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
const WRITES_PAGE = ["write", "setBody", "setContent", "response"];
const echoRule = (escape: string[], id: string, confidence: string, extra: object[]) => ({
  id, languages: ["php"], severity: "ERROR", mode: "taint",
  message: "Visitor input is printed in the page, apparently without escaping, so a crafted link can run a script in the visitor's browser. Use htmlspecialchars().",
  metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM", confidence),
  "pattern-sources": [...PHP_INPUT, { patterns: [{ pattern: "$_SERVER[$KEY]" }, matches("$KEY", String.raw`^["']?(PHP_SELF|PATH_INFO|ORIG_PATH_INFO)["']?$`)] }],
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
const SERVER_OWN = "REMOTE_ADDR|REMOTE_PORT|SERVER_ADDR|SERVER_PORT|DOCUMENT_ROOT|SCRIPT_FILENAME|SCRIPT_NAME|REQUEST_TIME|REQUEST_TIME_FLOAT|GATEWAY_INTERFACE|SERVER_SOFTWARE|SERVER_PROTOCOL|HTTPS";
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
const RUNS_SQL = ["query", "exec", "prepare", "executeQuery", "executeStatement", "createQuery", "multi_query", "real_query", "get_results", "get_row", "get_var", "get_col"];
const sqlRule = (id: string, confidence: string, passers: string[], sinks: object[]) => ({
  id, languages: ["php"], severity: "ERROR", mode: "taint",
  message: "Visitor input is part of a database command, so a visitor may read or change other data. Pass values separately, with a ? in the command.",
  metadata: meta("SQL Injection", "HIGH", confidence),
  "pattern-sources": PHP_INPUT,
  "pattern-sanitizers": [...calls(["intval", "floatval", "count", "strlen", "in_array", "md5", "sha1", "hash", "bin2hex", "mysqli_real_escape_string", "pg_escape_literal", "pg_escape_identifier", "esc_sql", "absint"]), ...each(["$D->quote(...)", "$D->quoteIdentifier(...)", "$D->real_escape_string(...)"]), ...FILTERED, ...NUMBER_OR_YES_NO, asKey, throughOwnCode(passers, [...RAW_SQL, ...RUNS_SQL, "mysqli_query", "mysqli_multi_query", "pg_query"])],
  "pattern-sinks": sinks,
});
const COMMANDS = ["exec", "shell_exec", "system", "passthru", "popen", "proc_open"];

/**
 * Finds functions of the project that return what they were given, such as a tidy() around trim(). Each match names the function in its message.
 * What such a function returns is still what the visitor typed.
 */
export const passerRules = (escape: string[]) => JSON.stringify({ rules: [["prints", [...SAFE_TO_PRINT(escape)]], ["names-file", SAFE_IN_FILE_NAME]].flatMap(([use, safe]) =>
  [["named", "function $F(..., $GIVEN, ...) { ... }"], ["held", "$F = function (..., $GIVEN, ...) { ... };"]].map(([kind, shape]) => ({
    id: `${use}-${kind}`, languages: ["php"], severity: "INFO", mode: "taint", message: "$F",
    "pattern-sources": [{ patterns: [{ "focus-metavariable": "$GIVEN" }, { "pattern-inside": shape }] }],
    "pattern-sanitizers": [...(safe as object[]), throughOwnCode([]), asKey], "pattern-sinks": [{ pattern: "return $RESULT;" }],
  }))) });

/** Functions of the project that hand their input back, for text that is printed and for file names. */
export interface Passers { prints: string[]; namesFile: string[] }
export const NO_PASSERS: Passers = { prints: [], namesFile: [] };
/** Short functions held in a variable, which the patterns above cannot describe: $f = fn($x) => trim($x). */
export function shortPassers(php: string): string[] {
  const start = new RegExp(String.raw`(\$[a-z_]\w{0,100})\s{0,20}=\s{0,20}(?:static\s{1,20})?fn\s{0,20}\(([^()]{0,300})\)\s{0,20}(?::\s{0,20}\??\w{1,50}\s{0,20})?=>\s{0,20}(?:(?:${HANDS_BACK})\s{0,5}\(\s{0,20})*(?:\(string\)\s{0,5})?(\$\w{1,100})\s{0,20}(?:[;,).]|\?[?:])`, "gi");
  return [...php.matchAll(start)].filter((m) => /[a-z]/.test(m[1]!) && m[2]!.split(/[\s,&=]+/).includes(m[3]!)).map((m) => m[1]!);
}

export const phpRules = (escape: string[], passers: Passers): object[] => [
  echoRule(escape, "echo-from-request", "MEDIUM", [throughOwnCode(passers.prints, WRITES_PAGE), asKey]),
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
  sqlRule("sql-from-request", "MEDIUM", passers.prints, [
    argument("$D->$RUN($ARG, ...)", "$ARG", matches("$RUN", `^(${RUNS_SQL.join("|")})$`), matches("$D", NOT_REQUEST)),
    argument("mysqli_query($LINK, $ARG, ...)"), argument("mysqli_multi_query($LINK, $ARG)"), argument("pg_query($LINK, $ARG)"),
  ]),
  {
    id: "command-from-request", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "Visitor input is part of a command that runs on the server, so a visitor may run commands of their own. Avoid the command, or use escapeshellarg().",
    metadata: meta("Command Injection", "HIGH"),
    "pattern-sources": PHP_INPUT, "pattern-sanitizers": [...calls(["escapeshellarg", "escapeshellcmd", "intval", "floatval", "count", "strlen", "in_array", "md5", "sha1", "hash", "bin2hex"]), ...FILTERED, ...NUMBER_OR_YES_NO, asKey, throughOwnCode(passers.prints, COMMANDS)],
    "pattern-sinks": COMMANDS.map((c) => argument(`${c}($ARG, ...)`)),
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
      { "metavariable-regex": { metavariable: "$X", regex: "(?i)^(?!.*hash).*(passw|\\bpwd\\b).*" } },
    ],
  },
];
