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

/** Replaces Semgrep's rule of the same purpose, which does not know a project's own escaping helpers. */
export const REPLACED = ["php.lang.security.injection.echoed-request.echoed-request"];
export const ownRules = (escape: string[]) => JSON.stringify({ rules: [
  {
    id: "echo-from-request", languages: ["php"], severity: "ERROR", mode: "taint",
    message: "Visitor input is printed in the page, apparently without escaping, so a crafted link can run a script in the visitor's browser. Use htmlspecialchars().",
    metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM", "MEDIUM"),
    "pattern-sources": PHP_INPUT,
    "pattern-sanitizers": [
      ...calls(["htmlspecialchars", "htmlentities", "strip_tags", "intval", "floatval", "number_format", "count", "strlen", "mb_strlen", "in_array", "array_key_exists", "is_file", "preg_match", "password_hash", "hash", "md5", "sha1", "rawurlencode", "urlencode", "base64_encode", "bin2hex", "strtotime", "mktime", "round", "floor", "ceil", "abs", "is_numeric", "ctype_digit", ...escape]),
      // Only with a fixed format: letters in a format from the visitor end up in the page.
      ...["date", "gmdate"].map((f) => ({ pattern: `${f}("...", ...)` })),
      ...["(int) $X", "(float) $X", "(bool) $X", "isset($X)", "empty($X)", "$X === $Y", "$X !== $Y", "$X == $Y", "$X != $Y"].map((pattern) => ({ pattern })),
    ],
    "pattern-sinks": [{ pattern: "echo $...VARS;" }, { pattern: "print($X)" }, { pattern: "exit($X)" }, { pattern: "die($X)" }],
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
