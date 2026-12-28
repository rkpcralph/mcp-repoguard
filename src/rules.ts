/** Checks that Semgrep's free rules miss. JSON is valid YAML, which Semgrep accepts. */
const meta = (vulnerability_class: string, impact: string, confidence = "HIGH", likelihood = "HIGH") => ({ category: "security", subcategory: ["vuln"], confidence, likelihood, impact, vulnerability_class: [vulnerability_class] });
const PHP_INPUT = ["$_GET", "$_POST", "$_REQUEST", "$_COOKIE"].map((pattern) => ({ pattern }));

const calls = (names: string[]) => names.map((n) => ({ pattern: `${n}(...)` }));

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
/** Only real names: Semgrep also sees joining text with a dot as a call. The functions a rule looks for must be left out too, or the rule skips them. Exact: only what the call returns is trusted. Its arguments are not, because they can hold whole functions, as in most frameworks. */
const throughOwnCode = (sinks: string[] = []) => ({ exact: true, "pattern-either": [
  { patterns: [{ pattern: "$F(...)" }, { "metavariable-regex": { metavariable: "$F", regex: `(?i)^(?!\\\\?(${[HANDS_BACK, ...sinks].join("|")})$)[$a-z_\\\\][\\w\\\\]*$` } }] }, { pattern: "new $C(...)" },
  // Semgrep reads \trim(...) as method trim of an object named \.
  ...["$O->$M(...)", "$O::$M(...)"].map((pattern) => ({ patterns: [{ pattern }, { "metavariable-regex": { metavariable: "$O", regex: "^(?!\\\\$)" } }] })),
] });
/** Text that only chooses an entry from a list does not end up in the result. */
const asKey = { patterns: [{ pattern: "$LIST[$KEY]" }, { "focus-metavariable": "$KEY" }] };
const echoRule = (escape: string[], id: string, confidence: string, extra: object[]) => ({
  id, languages: ["php"], severity: "ERROR", mode: "taint",
  message: "Visitor input is printed in the page, apparently without escaping, so a crafted link can run a script in the visitor's browser. Use htmlspecialchars().",
  metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM", confidence),
  "pattern-sources": PHP_INPUT,
  "pattern-sanitizers": [
    ...calls(["htmlspecialchars", "htmlentities", "strip_tags", "intval", "floatval", "number_format", "count", "strlen", "mb_strlen", "in_array", "array_key_exists", "is_file", "preg_match", "password_hash", "hash", "md5", "sha1", "rawurlencode", "urlencode", "base64_encode", "bin2hex", "strtotime", "mktime", "round", "floor", "ceil", "abs", "is_numeric", "ctype_digit", ...escape]),
    // Only with a fixed format: letters in a format from the visitor end up in the page.
    ...["date", "gmdate"].map((f) => ({ pattern: `${f}("...", ...)` })),
    // Without < a value cannot end the script block or start a tag.
    { pattern: "json_encode($X, <... JSON_HEX_TAG ...>)" },
    ...["(int) $X", "(float) $X", "(bool) $X", "isset($X)", "empty($X)", "$X === $Y", "$X !== $Y", "$X == $Y", "$X != $Y"].map((pattern) => ({ pattern })),
    ...extra,
  ],
  "pattern-sinks": [{ pattern: "echo $...VARS;" }, { pattern: "print($X)" }, { pattern: "exit($X)" }, { pattern: "die($X)" }],
});

const FILE_FIRST = ["file_get_contents", "file_put_contents", "fopen", "file", "readfile", "unlink", "copy", "rename", "mkdir", "rmdir", "opendir", "scandir", "glob", "parse_ini_file", "simplexml_load_file", "highlight_file", "show_source", "gzopen", "gzfile", "readgzfile", "zip_open", "touch", "chmod", "chown", "chgrp", "symlink", "link", "readlink", "tempnam", "move_uploaded_file", "file_exists", "is_file", "is_dir", "is_readable", "is_writable", "is_link", "is_executable", "filesize", "filemtime", "filetype", "fileperms", "stat", "lstat", "mime_content_type", "exif_read_data", "getimagesize", "md5_file", "sha1_file", "opcache_compile_file"];
const FILE_SECOND = ["copy", "rename", "symlink", "link", "hash_file", "finfo_file"];
/** What the web server itself fills in cannot be chosen freely by a visitor. */
const SERVER_OWN = "REMOTE_ADDR|REMOTE_PORT|SERVER_ADDR|SERVER_PORT|DOCUMENT_ROOT|SCRIPT_FILENAME|SCRIPT_NAME|REQUEST_TIME|REQUEST_TIME_FLOAT|GATEWAY_INTERFACE|SERVER_SOFTWARE|SERVER_PROTOCOL|HTTPS";
const fileRule = (id: string, confidence: string, extra: object[]) => ({
  id, languages: ["php"], severity: "WARNING", mode: "taint",
  message: "Visitor input is part of a file name, so a visitor may reach other files on the server. Use basename(), or choose from a fixed list.",
  metadata: meta("File Name from Visitor Input", "MEDIUM", confidence, "MEDIUM"),
  "pattern-sources": [...PHP_INPUT, { patterns: [{ pattern: "$_SERVER[$KEY]" }, { "metavariable-regex": { metavariable: "$KEY", regex: `^(?!["']?(${SERVER_OWN})["']?$).*` } }] }],
  "pattern-sanitizers": [
    ...calls(["basename", "realpath", "hash", "hash_hmac", "md5", "sha1", "crc32", "bin2hex", "intval", "floatval", "count", "strlen", "in_array", "date", "gmdate", "strtotime", "ctype_alnum", "ctype_digit", "ctype_xdigit", "preg_match"]),
    ...["(int) $X", "(float) $X", "(bool) $X", "isset($X)", "empty($X)", "$X === $Y", "$X !== $Y", "$X == $Y", "$X != $Y"].map((pattern) => ({ pattern })),
    ...extra,
  ],
  "pattern-sinks": [
    ...FILE_FIRST.map((f) => ({ exact: true, patterns: [{ pattern: `${f}($FILE, ...)` }, { "focus-metavariable": "$FILE" }] })),
    ...FILE_SECOND.map((f) => ({ exact: true, patterns: [{ pattern: `${f}($A, $FILE, ...)` }, { "focus-metavariable": "$FILE" }] })),
  ],
});

/** Replaces Semgrep's rule of the same purpose, which does not know a project's own escaping helpers. */
export const REPLACED = ["php.lang.security.injection.echoed-request.echoed-request", "php.lang.security.injection.printed-request.printed-request", "php.lang.security.injection.tainted-filename.tainted-filename"];
export const ownRules = (escape: string[]) => JSON.stringify({ rules: [
  echoRule(escape, "echo-from-request", "MEDIUM", [throughOwnCode(), asKey]),
  // The same without that exception. It mostly finds stored data that was looked up with a visitor's id, so it is only a weak hint.
  echoRule(escape, "echo-after-own-function", "LOW", []),
  fileRule("file-name-from-request", "MEDIUM", [throughOwnCode([...FILE_FIRST, ...FILE_SECOND]), asKey]),
  fileRule("file-name-after-own-function", "LOW", []),
  {
    id: "upload-keeps-client-name", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "The uploaded file is stored under a name the visitor chose. That allows a script such as shell.php to be uploaded and run. Generate the name yourself and check the type.",
    metadata: meta("Unsafe File Upload", "HIGH"),
    "pattern-sources": [{ pattern: '$_FILES[...]["name"]' }, { pattern: "$_FILES[...]['name']" }],
    "pattern-sanitizers": [{ pattern: "pathinfo(...)" }, { pattern: "hash(...)" }, { pattern: "md5(...)" }, { pattern: "sha1(...)" }],
    "pattern-sinks": [{ patterns: [{ pattern: "move_uploaded_file($FROM, $TO)" }, { "focus-metavariable": "$TO" }] }],
  },
  {
    id: "include-from-request", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "Visitor input decides which file is included, so a visitor can read or run other files on the server. Choose from a fixed list instead.",
    metadata: meta("Path Traversal", "HIGH"),
    "pattern-sources": PHP_INPUT, "pattern-sanitizers": [{ pattern: "basename(...)" }],
    "pattern-sinks": [{ pattern: "include($X)" }, { pattern: "include_once($X)" }, { pattern: "require($X)" }, { pattern: "require_once($X)" }],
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
  {
    id: "dom-html-from-url", languages: ["javascript", "typescript"], severity: "ERROR", mode: "taint",
    message: "Text from the page address is placed in the page as HTML, so a crafted link can run a script in the visitor's browser. Use textContent, or clean it first.",
    metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM"),
    "pattern-sources": [{ pattern: "location.hash" }, { pattern: "location.search" }, { pattern: "location.href" }, { pattern: "window.location.hash" }, { pattern: "window.location.search" }, { pattern: "document.URL" }, { pattern: "document.referrer" }],
    "pattern-sanitizers": [{ pattern: "DOMPurify.sanitize(...)" }, { pattern: "encodeURIComponent(...)" }, { pattern: "parseInt(...)" }, { pattern: "Number(...)" }],
    "pattern-sinks": [{ patterns: [{ "pattern-either": [{ pattern: "$E.innerHTML = $V" }, { pattern: "$E.outerHTML = $V" }] }, { "focus-metavariable": "$V" }] }, { pattern: "document.write(...)" }, { pattern: "$E.insertAdjacentHTML(...)" }],
  },
] });
