/** Checks for Rust web code, and for C and C++. Semgrep's free rules find next to nothing in Rust and C++. */
import { argument, each, GUARD, matches, meta } from "./php.ts";
import { TEXT } from "./web.ts";

const code = String.raw;
const SSRF = "Server-Side Request Forgery (SSRF)", XSS = "Cross-Site-Scripting (XSS)";

// ---- Rust: Actix, Axum, Rocket and Warp
const RS_NUMBER = "(i|u)(8|16|32|64|128|size)|f32|f64|bool|char|Uuid|NaiveDate|DateTime";
/** What these frameworks fill from a request. A value that can only be a number or date is harmless. */
const RS_TYPE = code`^(&\s*)?(\w+::)*((Query|Form|Json|Path|TypedHeader|Either|Option<Query|Option<Form|LossyForm|Lenient)<(?!\(?\s*(Vec<|Option<)?(${RS_NUMBER})\b[^,]*>*$).*|Multipart|HeaderMap|Bytes|RawQuery|RawForm|CookieJar.*|BodyStream|Payload)$`;
/** This also matches "pub", "async" and a function that says what it returns. */
const shape = "fn $F(..., $P: $T, ...) { ... }";
const RS_INPUT: object[] = [
  { patterns: [{ pattern: shape }, { "focus-metavariable": "$P" }, matches("$T", RS_TYPE)] },
  // Rocket hands over plain parameters, so there the address above the function tells.
  { patterns: [{ pattern: `#[$VERB(...)]\n${shape}` }, { "focus-metavariable": "$P" }, matches("$VERB", "^(get|post|put|patch|delete|head)$"), matches("$T", code`^(&\s*('\w+\s+)?str|String|PathBuf|&\s*('\w+\s+)?RawStr|Option<(&\s*('\w+\s+)?str|String)>)$`)] },
  { patterns: [{ "pattern-either": each(["$REQ.$PART()", "$REQ.$PART().$GET(...)"]) }, matches("$REQ", "^(req|request|http_req|parts)$"), matches("$PART", "^(query_string|match_info|headers|uri|cookie|path)$")] },
];
const RS_BACK = "to_string|to_owned|clone|cloned|copied|into|as_str|as_ref|as_deref|as_bytes|as_mut|borrow|deref|trim|trim_start|trim_end|trim_matches|trim_start_matches|trim_end_matches|replace|replacen|to_lowercase|to_uppercase|to_ascii_lowercase|unwrap|unwrap_or|unwrap_or_default|unwrap_or_else|expect|ok|ok_or|ok_or_else|map|map_err|and_then|join|push|push_str|concat|split|splitn|lines|next|nth|last|first|collect|iter|into_iter|into_inner|get|value|to_str|to_string_lossy|from|from_utf8|from_utf8_lossy|new|Some|Ok|Path|PathBuf|String|parse_url|display|to_path_buf|as_path|decode|next_field|text|bytes|build|finish|status|content_type|header|Ok|insert_header|append_header";
const RS_CLIENT = "get|post|put|patch|delete|head|request|send|json|query";
const RS_SQL = "execute|query|query_as|query_as_with|query_with|query_scalar|query_one|query_opt|query_row|query_map|query_drop|query_first|query_iter|exec|exec_drop|prepare|batch_execute|simple_query|execute_batch|fetch_all|fetch_one|fetch_optional|execute_unprepared|sql_query|raw_sql|raw|from_string";
const RS_FILE = "read|read_to_string|read_dir|write|remove_file|remove_dir|remove_dir_all|create_dir|create_dir_all|copy|rename|open|create|open_async";
const trust = (names: string) => ({ exact: true, "pattern-either": [
  { patterns: [{ pattern: "$F(...)" }, matches("$F", code`^(?!(\w+::)*(${names})$)[\w:]+$`)] },
  { patterns: [{ pattern: "$O.$M(...)" }, matches("$M", `^(?!(${names})$).*`)] },
] });
// "x" and "&x" each need a part of their own, or the one for "x" also takes "&x" and the check does not count.
const guarded = [["$F(&$X)", "$O.$F(&$X)"], ["$F($X)", "$O.$F($X)"]].map((l) => ({ "by-side-effect": true, patterns: [{ "pattern-either": each(l) }, matches("$F", code`^(\w+::)*${GUARD}$`), matches("$X", "^[^&].*"), { "focus-metavariable": "$X" }] }));
/** Only the start of an address decides which server it goes to. */
const behindStart = [{ patterns: [{ pattern: "format!($TEXT, ...)" }, matches("$TEXT", code`^"(https?://[^/{"]+[/?#]|/[^/\\{"]|\?)`)] }];
interface Kind { id: string; message: string; about: object; severity?: string; safe?: object[]; sinks: object[] }
const rs = (k: Kind) => ({ id: k.id, languages: ["rust"], severity: k.severity ?? "ERROR", mode: "taint", message: k.message, metadata: k.about, "pattern-sources": RS_INPUT, "pattern-sinks": k.sinks,
  "pattern-sanitizers": [...each(["$X.len()", "$X.is_empty()", "$X == $Y", "$X != $Y", "$X.contains(...)", "$X.starts_with(...)"]), trust(`${RS_BACK}|${RS_CLIENT}|${RS_SQL}|${RS_FILE}|arg|args|body|Html|RawHtml|PreEscaped|to|temporary|permanent|${GUARD}`), ...(k.safe ?? [])] });
const rsCall = (object: string, names: string, ...more: object[]) => argument(`${object}.$RUN($ARG, ...)`, "$ARG", matches("$RUN", `^(${names})$`), ...more);
const rsFn = (names: string) => argument("$FN($ARG, ...)", "$ARG", matches("$FN", `^(${names})$`));
const SHELL = code`(?s).*Command::new\(\s*"([\w/\\.:]*[/\\])?(sh|bash|zsh|dash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)"\s*\).*`;
const RS_DB = code`(?is)^[&*(\s]*[\w.]*(con|conn|connection|db|database|tx|trx|transaction|client|pool|sql|pg)\w*(\(\))?[\w.()?\s]*$`;
const rust = [
  rs({ id: "rs-command-from-request", message: TEXT.command, about: meta("Command Injection", "HIGH"), sinks: [rsCall("$C", "arg|args", matches("$C", SHELL)), rsFn(code`(\w+::)*Command::new`)] }),
  rs({ id: "rs-sql-from-request", message: TEXT.sql, about: meta("SQL Injection", "HIGH"), sinks: [
    rsFn(code`(sqlx::|diesel::|diesel::dsl::)(query|query_as|query_as_with|query_with|query_scalar|sql_query|raw_sql)|query_as|query_scalar|sql_query|raw_sql|(sea_orm::)?Statement::from_string`), argument("sqlx::$FN::<$A, $B>($ARG)"), argument("sqlx::$FN::<$A, $B, $C>($ARG)"),
    rsCall("$DB", RS_SQL.replace("|raw|", "|"), matches("$DB", RS_DB)), argument("Statement::from_string($ANY, $ARG)"),
  ] }),
  rs({ id: "rs-file-name-from-request", message: TEXT.file, about: meta("Path Traversal", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: each(["$X.file_name()", "sanitize_filename::sanitize(...)", "sanitize(...)"]), sinks: [
    rsFn(code`(\w+::)*fs::(${RS_FILE})|(\w+::)*(File|NamedFile)::(open|create|open_async)`),
  ] }),
  rs({ id: "rs-server-request-from-visitor", message: TEXT.request, about: meta(SSRF, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart, ...guarded], sinks: [
    rsFn(code`(reqwest::|reqwest::blocking::|ureq::|surf::)(get|post|put|delete)`), rsCall("$HTTP", "get|post|put|patch|delete|head", matches("$HTTP", code`(?is)^[&\s]*([\w.]*(http|client|reqwest|agent)\w*(\(\))?|.*Client::(new|default)\(\).*)$`)), argument("$HTTP.request($VERB, $ARG)"),
  ] }),
  rs({ id: "rs-redirect-from-request", message: TEXT.redirect, about: meta("Open Redirect", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart, ...guarded], sinks: [
    rsFn(code`(\w+::)*Redirect::(to|temporary|permanent|found|see_other)`), argument("$R.$SET(($NAME, $ARG))", "$ARG", matches("$SET", "^(append_header|insert_header|header)$"), matches("$NAME", code`(?i)^"location"$|.*\bLOCATION$`)), argument("$R.$SET($NAME, $ARG)", "$ARG", matches("$SET", "^(header|insert|append_header|insert_header)$"), matches("$NAME", code`(?i)^"location"$|.*\bLOCATION$`)),
  ] }),
  rs({ id: "rs-page-from-request", message: TEXT.page, about: meta(XSS, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [{ patterns: [{ "pattern-either": each(["$F(...)", "$O.$F(...)"]) }, matches("$F", code`^(\w+::)*(\w*escape\w*|clean|sanitize\w*|encode_\w+|render)$`)] }], sinks: [
    rsFn(code`(\w+::)*(Html|RawHtml|PreEscaped)`), argument("$R.content_type($TYPE).body($ARG)", "$ARG", matches("$TYPE", "(?i).*html.*")), argument("$R.$SET(($NAME, $TYPE)).body($ARG)", "$ARG", matches("$TYPE", "(?i).*html.*")),
  ] }),
  { id: "rs-sql-from-format", languages: ["rust"], severity: "WARNING", message: "This database command is put together as text. When one of its parts can come from outside, use placeholders instead.", metadata: meta("SQL Injection", "HIGH", "LOW", "LOW"), patterns: [
    { "pattern-either": each(["$FN(&format!($TEXT, ...), ...)", "$FN(format!($TEXT, ...), ...)", "$O.$FN(&format!($TEXT, ...), ...)", "$O.$FN(format!($TEXT, ...), ...)"]) }, matches("$FN", code`^(\w+::)*(${RS_SQL})$`), matches("$TEXT", code`(?is)^r?#*"\s*(select|insert|update|delete|replace|with)\s.*`)] },
];

// ---- C and C++. Without a visitor to follow, the call itself and how its text was made have to tell.
const C = ["c", "cpp"];
interface Call { id: string; languages?: string[]; message: string; about: object; severity?: string; patterns: object[] }
const c = (k: Call) => ({ id: k.id, languages: k.languages ?? C, severity: k.severity ?? "WARNING", message: k.message, metadata: k.about, patterns: k.patterns });
/** Not a fixed text, a constant such as FORMAT, or a translation such as _("text"). */
const notFixed = (name: string) => matches(name, code`(?s)^(?!(L|u8|u|U|R)?")(?![A-Z][A-Z0-9_]*(\b|\())(?!(_|N_|gettext|dgettext|ngettext|tr|PSTR|F)\().*`);
/** Text that was put together from parts. */
const C_MADE: object[] = [
  ...["$A", "$B"].map((side) => ({ patterns: [{ pattern: "$A + $B" }, matches(side, code`(?s).*".*`)] })),
  ...["sprintf($BUF, $FORM, ...)", "snprintf($BUF, $SIZE, $FORM, ...)"].map((p) => ({ "by-side-effect": true, patterns: [{ pattern: p }, { "focus-metavariable": "$BUF" }, matches("$FORM", code`(?s).*%[-0-9.*]*s.*`)] })),
  { "by-side-effect": true, patterns: [{ pattern: "strcat($BUF, $TEXT)" }, { "focus-metavariable": "$BUF" }, notFixed("$TEXT")] }, { "by-side-effect": true, patterns: [{ pattern: "$BUF += $TEXT" }, { "focus-metavariable": "$BUF" }, notFixed("$TEXT")] },
  { pattern: "fmt::format(...)" }, { pattern: "std::format(...)" }, { pattern: "absl::StrCat(...)" },
];
/** What comes from outside the program. */
const C_OUTSIDE: object[] = [{ pattern: "argv[$I]" }, { pattern: "getenv(...)" }, { pattern: "std::getenv(...)" },
  ...["fgets($BUF, ...)", "gets($BUF)", "recv($S, $BUF, ...)", "recvfrom($S, $BUF, ...)", "read($S, $BUF, ...)", "fread($BUF, ...)", "getline(&$BUF, ...)", "std::getline($IN, $BUF)", "std::cin >> $BUF", "cin >> $BUF"].map((p) => ({ "by-side-effect": true, patterns: [{ pattern: p }, { "focus-metavariable": "$BUF" }] }))];
const cMade = (id: string, message: string, about: object, names: string, sources: object[], severity = "ERROR") => ({ id, languages: C, severity, mode: "taint", message, metadata: about, "pattern-sources": sources, "pattern-sinks": ["$FN($ARG, ...)", "$FN($FIRST, $ARG, ...)"].map((p, i) => argument(p, "$ARG", matches("$FN", `^(${names.split(" ")[i]!})$`))).filter((_, i) => names.split(" ")[i] !== "-") });
const SHELL_TEXT = "This command is put together from parts and run by a shell, so a part that comes from outside can run other commands. Start the program without a shell, for example with execv and a list of arguments.";
const native = [
  cMade("c-command-from-parts", SHELL_TEXT, meta("Command Injection", "HIGH", "MEDIUM"), "(std::)?system|_?popen|_wsystem -", C_MADE),
  cMade("c-command-from-outside", "Text from outside the program is run as a command by a shell. Whoever controls that text can run any command.", meta("Command Injection", "HIGH", "MEDIUM"), "(std::)?system|_?popen|_wsystem|execlp|execvp -", C_OUTSIDE),
  cMade("c-sql-from-parts", "This database command is put together as text, so a part that comes from outside can change the command. Use a prepared statement with placeholders.", meta("SQL Injection", "HIGH", "MEDIUM"), "- sqlite3_exec|sqlite3_prepare(_v2|_v3)?|mysql_query|mysql_real_query|PQexec|PQprepare|PQsendQuery", C_MADE),
  c({ id: "c-command-not-fixed", message: "This runs a command that is not a fixed text, through a shell. When any part can come from outside, it can run other commands.", about: meta("Command Injection", "HIGH", "LOW", "LOW"), patterns: [{ "pattern-either": each(["system($ARG)", "std::system($ARG)", "popen($ARG, ...)", "_popen($ARG, ...)"]) }, notFixed("$ARG")] }),
  c({ id: "c-format-not-fixed", message: "The text that decides how this is printed is not fixed. When it can come from outside, it can read or overwrite memory. Write printf(\"%s\", text) instead.", about: meta("Format String", "HIGH", "MEDIUM"), patterns: [
    { "pattern-either": each(["printf($ARG)", "std::printf($ARG)", "fprintf($OUT, $ARG)", "std::fprintf($OUT, $ARG)", "sprintf($OUT, $ARG)", "snprintf($OUT, $SIZE, $ARG)", "syslog($LEVEL, $ARG)"]) }, notFixed("$ARG")] }),
  c({ id: "c-sprintf-without-size", message: "sprintf does not check whether the text fits, so a long text overwrites other memory. Use snprintf with the size of the buffer.", about: meta("Buffer Overflow", "HIGH", "MEDIUM", "MEDIUM"), patterns: [{ "pattern-either": each(["sprintf($BUF, $FORM, ...)", "std::sprintf($BUF, $FORM, ...)", "vsprintf($BUF, $FORM, ...)"]) }, matches("$FORM", code`(?s).*%[-0-9]*s.*`)] }),
  c({ id: "cpp-copy-without-size", languages: ["cpp"], message: "This does not check whether the text fits, so a long text overwrites other memory. Use std::string, or a function that takes the size of the buffer.", about: meta("Buffer Overflow", "HIGH", "MEDIUM", "MEDIUM"), patterns: [{ "pattern-either": [
    { patterns: [{ "pattern-either": each(["strcpy($BUF, $TEXT)", "std::strcpy($BUF, $TEXT)", "strcat($BUF, $TEXT)", "std::strcat($BUF, $TEXT)", "wcscpy($BUF, $TEXT)", "wcscat($BUF, $TEXT)"]) }, notFixed("$TEXT")] }, { pattern: "gets(...)" }, { patterns: [{ "pattern-either": each(["scanf($FORM, ...)", "sscanf($IN, $FORM, ...)", "fscanf($IN, $FORM, ...)"]) }, matches("$FORM", code`(?s).*%s.*`)] }] }] }),
  c({ id: "c-copy-size-not-checked", message: "This copies into a buffer of a fixed size, and no check of the length was seen in this function.", about: meta("Buffer Overflow", "HIGH", "LOW", "LOW"), patterns: [
    { "pattern-inside": "$TYPE $BUF[$SIZE];\n..." }, { "pattern-either": each(["memcpy($BUF, $FROM, $LEN)", "std::memcpy($BUF, $FROM, $LEN)", "memmove($BUF, $FROM, $LEN)"]) }, matches("$LEN", code`^[a-z_]\w*$`), { "pattern-not-inside": "if (<... $LEN ...>) { ... }\n..." }, { "pattern-not-inside": "if (<... $LEN ...>) return ...;\n..." }, { "pattern-not-inside": "$LEN = <... sizeof($BUF) ...>;\n..." }] }),
  c({ id: "c-unsafe-temporary-name", message: "Another program can take this file name between making it up and opening it. Use mkstemp or tmpfile.", about: meta("Race Condition", "MEDIUM", "MEDIUM", "MEDIUM"), patterns: [{ "pattern-either": each(["tmpnam(...)", "std::tmpnam(...)", "tempnam(...)", "mktemp(...)"]) }] }),
  c({ id: "c-certificate-not-checked", severity: "ERROR", message: "The certificate of the server is not checked, so anyone on the way can read and change what is sent.", about: meta("Improper Certificate Validation", "HIGH"), patterns: [{ "pattern-either": [
    { patterns: [{ pattern: "curl_easy_setopt($H, $WHAT, $OFF)" }, matches("$WHAT", "^CURLOPT_SSL_VERIFY(PEER|HOST)$"), matches("$OFF", "^(0|0L|0l|false|FALSE)$")] }, { pattern: "SSL_CTX_set_verify($X, SSL_VERIFY_NONE, ...)" }, { pattern: "SSL_set_verify($X, SSL_VERIFY_NONE, ...)" }] }] }),
  c({ id: "cpp-wrong-delete", languages: ["cpp"], message: "This was made with new[], so it has to be removed with delete[]. Better: use std::vector.", about: meta("Memory Issues", "MEDIUM", "HIGH", "MEDIUM"), patterns: [{ "pattern-either": each(["$T *$P = new $U[$N];\n...\ndelete $P;", "$P = new $U[$N];\n...\ndelete $P;"]) }, { "focus-metavariable": "$P" }] }),
  ...[["cpp-removed-twice", "This memory is released twice, which can crash the program or let an attacker take it over. Use std::unique_ptr.", ["delete $P;\n...\ndelete $P;", "delete[] $P;\n...\ndelete[] $P;", "free($P);\n...\nfree($P);"]], ["cpp-used-after-delete", "This memory is used after it was released, which can crash the program or let an attacker take it over. Use std::unique_ptr.", ["delete $P;\n...\n$P->$M(...);", "delete $P;\n...\n*$P = $V;", "delete $P;\n...\n$P->$M = $V;", "delete[] $P;\n...\n$P[$I] = $V;", "free($P);\n...\n$P[$I] = $V;", "free($P);\n...\n$P->$M = $V;", "delete $P;\n...\nreturn *$P;"]]].map(([id, message, list]) =>
    c({ id: id as string, languages: ["cpp"], message: message as string, about: meta("Memory Issues", "HIGH", "MEDIUM", "MEDIUM"), patterns: [{ "pattern-either": each(list as string[]) }, { "pattern-not-regex": code`=\s*delete\s*;` }, ...["delete $P;\n...\n$P = $NEW;\n...", "free($P);\n...\n$P = $NEW;\n...", "delete $P;\n...\nreturn;\n...", "delete $P;\n...\nbreak;\n..."].map((p) => ({ "pattern-not": p }))] })),
];

export const nativeRules: object[] = [...rust, ...native];
