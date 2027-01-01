import { dotnetRules } from "./dotnet.ts";
import { nativeRules } from "./native.ts";
import { typedRules } from "./typed.ts";
import { NO_PASSERS, type Passers, meta, phpRules } from "./php.ts";

/** Semgrep's rules that the own rules replace, because those do not know a project's own functions. */
export const REPLACED = ["php.lang.security.injection.echoed-request.echoed-request", "php.lang.security.injection.printed-request.printed-request", "php.lang.security.injection.tainted-filename.tainted-filename", "php.lang.security.injection.tainted-sql-string.tainted-sql-string", "php.lang.security.injection.tainted-exec.tainted-exec", "php.lang.security.tainted-exec.tainted-exec",
  "javascript.express.security.audit.express-open-redirect.express-open-redirect", "python.django.security.injection.open-redirect.open-redirect", "python.flask.security.open-redirect.open-redirect",
  "python.django.security.injection.tainted-sql-string.tainted-sql-string", "python.flask.security.injection.tainted-sql-string.tainted-sql-string",
  "javascript.express.security.audit.xss.direct-response-write.direct-response-write", "python.flask.security.audit.directly-returned-format-string.directly-returned-format-string"];
/** Checks that Semgrep's free rules miss. JSON is valid YAML, which Semgrep accepts. */
export const ownRules = (escape: string[], passers: Passers = NO_PASSERS) => JSON.stringify({ rules: [
  ...phpRules(escape, passers),
  ...dotnetRules,
  ...nativeRules, ...typedRules,
  {
    id: "dom-html-from-url", languages: ["javascript", "typescript"], severity: "ERROR", mode: "taint",
    message: "Text from the page address is placed in the page as HTML, so a crafted link can run a script in the visitor's browser. Use textContent, or clean it first.",
    metadata: meta("Cross-Site-Scripting (XSS)", "MEDIUM"),
    "pattern-sources": [{ pattern: "location.hash" }, { pattern: "location.search" }, { pattern: "location.href" }, { pattern: "window.location.hash" }, { pattern: "window.location.search" }, { pattern: "document.URL" }, { pattern: "document.location.hash" }, { pattern: "document.location.search" }, { pattern: "document.location.href" }, { pattern: "window.location.href" },{ pattern: "document.referrer" }],
    "pattern-sanitizers": [{ pattern: "DOMPurify.sanitize(...)" }, { pattern: "encodeURIComponent(...)" }, { pattern: "parseInt(...)" }, { pattern: "Number(...)" }],
    "pattern-sinks": [{ patterns: [{ "pattern-either": [{ pattern: "$E.innerHTML = $V" }, { pattern: "$E.outerHTML = $V" }] }, { "focus-metavariable": "$V" }] }, { pattern: "document.write(...)" }, { pattern: "$E.insertAdjacentHTML(...)" }],
  },
] });
