/** Checks for C# and Java web code that Semgrep's free rules miss: what a visitor sends must not end up in a command, a query, a file name or a page. */
import { argument, each, GUARD, matches, meta } from "./php.ts";
import { TEXT } from "./web.ts";

const code = String.raw;
/** What the project's own functions return is not what the visitor typed. These calls do hand their input back, or are looked for themselves. */
const trust = (names: string) => ({ exact: true, "pattern-either": [
  { patterns: [{ pattern: "$F(...)" }, matches("$F", `^(?!(${names})$)[A-Za-z_]\\w*$`)] },
  { patterns: [{ pattern: "$O.$M(...)" }, matches("$M", `^(?!(${names})$).*`)] },
] });
const guarded = { patterns: [{ "pattern-either": [{ "pattern-inside": "if (<... $F($X, ...) ...>) { ... }" }, { "pattern-inside": "if (<... $O.$F($X, ...) ...>) { ... }" }] }, matches("$F", `^${GUARD}$`), { pattern: "$X" }] };
const guardedBefore = { "by-side-effect": true, patterns: [{ "pattern-either": each(["$F($X, ...)", "$O.$F($X, ...)"]) }, matches("$F", `^${GUARD}$`), { "focus-metavariable": "$X" }] };
const fixedList = { "by-side-effect": true, patterns: [{ pattern: "$LIST.$HAS($X)" }, matches("$HAS", "^(Contains|ContainsKey|contains|containsKey)$"), matches("$LIST", code`(?i)^[\w.]*(allow|valid|permit|known|safe|white|trusted|supported)[\w.]*$`), { "focus-metavariable": "$X" }] };
/** Only the start of an address decides which server it goes to. */
const behindStart = [
  { patterns: [{ pattern: "$A + $B" }, { "focus-metavariable": "$B" }, matches("$A", code`(?s)^["'](https?://[^/"]+[/?#]|/[^/\\"]|\?).*`)] },
  { patterns: [{ pattern: "$TEXT" }, matches("$TEXT", code`^[$@]{1,2}"(https?://[^/{"]+[/?#]|/[^/\\{"]|\?)`)] },
];

const SSRF = "Server-Side Request Forgery (SSRF)", XSS = "Cross-Site-Scripting (XSS)";
interface Kind { id: string; message: string; about: ReturnType<typeof meta>; severity?: string; safe?: object[]; sinks: object[] }
const build = (language: string, sources: object[], safe: object[]) => (k: Kind) => ({ id: k.id, languages: [language], severity: k.severity ?? "ERROR", mode: "taint", message: k.message, metadata: k.about, "pattern-sources": sources, "pattern-sanitizers": [...safe, ...(k.safe ?? [])], "pattern-sinks": k.sinks });
const call = (object: string, names: string, ...more: object[]) => argument(`${object}.$RUN($ARG, ...)`, "$ARG", matches("$RUN", `^(${names})$`), ...more);

// ---- C#
/** Numbers, dates and the application's own services are not text from a visitor. */
const CS_TYPE = code`^(?!(int|long|short|byte|uint|ulong|bool|decimal|double|float|char|Guid|System\.Guid|DateTime|DateTimeOffset|DateOnly|TimeOnly|TimeSpan|CancellationToken|HttpContext|HttpRequest|HttpResponse|ClaimsPrincipal)\??$)(?!I[A-Z](?!\w*FormFile)\w*(<|$))(?!.*(Service|Context|Repository|Manager|Logger|Client|Factory|Options|Db|Store|Provider|Mediator|Sender)(<.*)?\??$).*`;
const CS_INPUT: object[] = [
  { patterns: [{ "pattern-either": [
    { patterns: [{ "pattern-inside": "class $C { ... }" }, matches("$C", ".*Controller$")] },
    { patterns: [{ "pattern-inside": "class $C : $B { ... }" }, matches("$B", ".*(Controller|ControllerBase|PageModel)$")] },
    { "pattern-inside": "[ApiController]\nclass $C { ... }" },
  ] }, { "pattern-either": each(["public $RET $M(..., $T $P, ...) { ... }", "public async $RET $M(..., $T $P, ...) { ... }"]) }, { "focus-metavariable": "$P" }, matches("$T", CS_TYPE)] },
  ...["(..., $T $P, ...) => { ... }", "(..., $T $P, ...) => $E", "async (..., $T $P, ...) => { ... }", "async (..., $T $P, ...) => $E"].map((f) => ({ patterns: [{ pattern: `$APP.$MAP($PATH, ${f})` }, matches("$MAP", "^Map(Get|Post|Put|Patch|Delete)$"), { "focus-metavariable": "$P" }, matches("$T", CS_TYPE)] })),
  { patterns: [{ pattern: "$REQ.$PART" }, matches("$REQ", code`^(\w+\.|this\.)*([Rr]equest|req)$`), matches("$PART", "^(Query|Form|Headers|Cookies|RouteValues|QueryString|Params|RawUrl|Files)$")] },
];
const CS_BACK = "Trim|TrimStart|TrimEnd|ToString|ToLower|ToLowerInvariant|ToUpper|ToUpperInvariant|Replace|Substring|Split|Concat|Format|Join|Combine|GetFullPath|Insert|Remove|PadLeft|PadRight|Append|AppendLine|AppendFormat|FromBase64String|ToBase64String|GetString|GetBytes|First|FirstOrDefault|Single|SingleOrDefault|Last|LastOrDefault|ElementAt|ToList|ToArray|Select|Where|Concat|Normalize|UrlDecode|HtmlDecode|UnescapeDataString|Create|CreateRequest|TryGetValue|Get|ReadToEnd|ReadToEndAsync|ConfigureAwait";
const CS_SQL = "FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw|ExecuteSqlCommand|ExecuteSqlCommandAsync|FromSql|SqlQuery", CS_DAPPER = "Query|QueryAsync|QueryFirst|QueryFirstAsync|QueryFirstOrDefault|QueryFirstOrDefaultAsync|QuerySingle|QuerySingleAsync|QuerySingleOrDefault|QuerySingleOrDefaultAsync|QueryMultiple|QueryMultipleAsync|Execute|ExecuteAsync|ExecuteScalar|ExecuteScalarAsync|ExecuteReader|ExecuteReaderAsync";
const CS_FILE = "ReadAllText|ReadAllTextAsync|ReadAllBytes|ReadAllBytesAsync|ReadAllLines|ReadAllLinesAsync|ReadLines|Open|OpenRead|OpenText|OpenWrite|Create|CreateText|Delete|WriteAllText|WriteAllTextAsync|WriteAllBytes|WriteAllBytesAsync|WriteAllLines|WriteAllLinesAsync|AppendAllText|AppendAllTextAsync|AppendAllLines|AppendText|Copy|Move|Replace|CreateDirectory|GetFiles|EnumerateFiles|GetDirectories";
const CS_WEB = "GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|GetFromJsonAsync|PostAsync|PostAsJsonAsync|PutAsync|PutAsJsonAsync|PatchAsync|DeleteAsync|DownloadString|DownloadStringAsync|DownloadStringTaskAsync|DownloadData|DownloadFile|OpenRead|UploadString";
/** `from` and `also` are for following input through functions of the project. */
export const csRule = (k: Kind, from = CS_INPUT, also = "") => build("csharp", from, [
  ...each(["int.Parse(...)", "long.Parse(...)", "Guid.Parse(...)", "decimal.Parse(...)", "Convert.ToInt32(...)", "Convert.ToInt64(...)", "Convert.ToBoolean(...)", "Uri.EscapeDataString(...)", "$X.Length", "$X.Count", "$X == $Y", "$X != $Y", "string.IsNullOrEmpty(...)", "string.IsNullOrWhiteSpace(...)"]),
  { patterns: [{ pattern: "$LIST[$KEY]" }, { "focus-metavariable": "$KEY" }] }, fixedList,
  trust(`${CS_BACK}|${CS_SQL}|${CS_DAPPER}|${CS_FILE}|${CS_WEB}|Start|PhysicalFile|PhysicalFileResult|Redirect|RedirectPermanent|RedirectPreserveMethod|Content|Raw|WriteAsync|Write|Deserialize|File|Contains|ContainsKey|${GUARD}${also && `|${also}`}`),
])(k);
export const CS_FOLLOWED: Kind[] = [];
const cs = (k: Kind) => { if (!/redirect|page/.test(k.id)) CS_FOLLOWED.push(k); return csRule(k); };
const csNew = (names: string, ...shapes: string[]) => shapes.map((s) => argument(`new $TYPE${s}`, "$ARG", matches("$TYPE", code`^(.*\.)?(${names})$`)));
const csharp = [
  cs({ id: "cs-command-from-request", message: TEXT.command, about: meta("Command Injection", "HIGH"), sinks: [
    argument("Process.Start($ARG, ...)"), argument("Process.Start($FILE, $ARG, ...)"), argument("System.Diagnostics.Process.Start($ARG, ...)"), argument("System.Diagnostics.Process.Start($FILE, $ARG, ...)"),
    ...csNew("ProcessStartInfo", "($ARG, ...)", "($FILE, $ARG)", "(...) { ..., Arguments = $ARG, ... }", "{ ..., Arguments = $ARG, ... }", "{ ..., FileName = $ARG, ... }"), argument("$P.Arguments = $ARG"), argument("$P.StartInfo.FileName = $ARG"),
  ] }),
  cs({ id: "cs-sql-from-request", message: TEXT.sql, about: meta("SQL Injection", "HIGH"), sinks: [
    ...csNew(code`(Sql|Npgsql|MySql|Sqlite|SQLite|Oracle|OleDb|Odbc|Db)(Command|DataAdapter)`, "($ARG, ...)", "($ARG, ...) { ... }"), argument("$C.CommandText = $ARG"),
    call("$DB", CS_SQL.replace("|FromSql|SqlQuery", "")), { ...argument("$DB.$RUN<$T>($ARG, ...)", "$ARG", matches("$RUN", "^(SqlQueryRaw|SqlQuery)$")) },
    call("$DB", CS_DAPPER, matches("$DB", code`(?i).*(con|conn|connection|db|database|sql|dapper)\w*(\(\))?$`)), argument("$DB.$RUN<$T>($ARG, ...)", "$ARG", matches("$RUN", `^(${CS_DAPPER})$`), matches("$DB", code`(?i).*(con|conn|connection|db|database|sql|dapper)\w*(\(\))?$`)),
  ] }),
  cs({ id: "cs-file-name-from-request", message: TEXT.file, about: meta("Path Traversal", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: each(["Path.GetFileName(...)", "System.IO.Path.GetFileName(...)", "Path.GetFileNameWithoutExtension(...)", "Path.GetExtension(...)"]), sinks: [
    call("$FS", CS_FILE, matches("$FS", code`^(System\.IO\.)?(File|Directory)$`)), argument("PhysicalFile($ARG, ...)"), argument("$O.PhysicalFile($ARG, ...)"), ...csNew("FileStream|StreamWriter|FileInfo|DirectoryInfo|PhysicalFileResult", "($ARG, ...)"),
  ] }),
  cs({ id: "cs-redirect-from-request", message: TEXT.redirect, about: meta("Open Redirect", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart, guarded, guardedBefore], sinks: [
    argument("$F($ARG)", "$ARG", matches("$F", "^Redirect(Permanent|PreserveMethod|PermanentPreserveMethod)?$")), call("$RES", "Redirect", matches("$RES", code`^(.*\.)?(Response|Results|TypedResults|response)$`)), ...csNew("RedirectResult", "($ARG, ...)"),
  ] }),
  cs({ id: "cs-server-request-from-visitor", message: TEXT.request, about: meta(SSRF, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart, guarded, guardedBefore], sinks: [
    call("$HTTP", CS_WEB, matches("$HTTP", code`(?i).*(http|client|web)\w*(\(.*\))?$`)), argument("$HTTP.$RUN<$T>($ARG, ...)", "$ARG", matches("$RUN", "^GetFromJsonAsync$")), argument("WebRequest.Create($ARG)"), argument("WebRequest.CreateHttp($ARG)"), ...csNew("HttpRequestMessage", "($VERB, $ARG)"),
  ] }),
  cs({ id: "cs-page-from-request", message: TEXT.page, about: meta(XSS, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: each(["$E.HtmlEncode(...)", "$E.Encode(...)", "$E.Sanitize(...)", "$E.Serialize(...)"]), sinks: [
    argument("Content($ARG, $TYPE, ...)", "$ARG", matches("$TYPE", "(?i).*html.*")), argument("$R.Content($ARG, $TYPE, ...)", "$ARG", matches("$TYPE", "(?i).*html.*")), argument("$H.Raw($ARG)", "$ARG", matches("$H", code`^(.*\.)?Html$`)), ...csNew("HtmlString|MvcHtmlString", "($ARG)"), ...csNew("ContentResult", "{ ..., Content = $ARG, ..., ContentType = \"text/html\", ... }"),
    call("$RES", "WriteAsync|Write", matches("$RES", code`^(.*\.)?Response$`)),
  ] }),
  { id: "cs-unsafe-reader", languages: ["csharp"], severity: "WARNING", message: "This reader makes any object that the data names. Data from outside can then run code on the server. Use System.Text.Json instead; Microsoft has removed BinaryFormatter from .NET 9.", metadata: meta("Insecure Deserialization", "HIGH", "MEDIUM", "MEDIUM"), patterns: [{ "pattern-either": each(["new $TYPE()", "new $TYPE(...)"]) }, matches("$TYPE", code`^(.*\.)?(BinaryFormatter|LosFormatter|SoapFormatter|NetDataContractSerializer|ObjectStateFormatter)$`)] },
];

// ---- Java: only what the registry misses
const JAVA_TEXT = code`^(String|String\[\]|List<String>|Map<String, ?String>|URI|URL|MultipartFile)$`;
const JAVA_INPUT: object[] = [
  ...["RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue", "ModelAttribute"].flatMap((a) => [`@${a} $T $P`, `@${a}(...) $T $P`]).map((p) => ({ patterns: [{ pattern: `$RET $M(..., ${p}, ...) { ... }` }, { "focus-metavariable": "$P" }, matches("$T", JAVA_TEXT)] })),
  { patterns: [{ pattern: "$REQ.$READ(...)" }, matches("$READ", "^(getParameter|getHeader|getQueryString|getPathInfo|getParameterValues)$")] },
];
const JAVA_WEB = "getForObject|getForEntity|postForObject|postForEntity|exchange|put|delete|headForHeaders|patchForObject|execute";
const java_ = build("java", JAVA_INPUT, [
  ...each(["Integer.parseInt(...)", "Long.parseLong(...)", "Integer.valueOf(...)", "Long.valueOf(...)", "UUID.fromString(...)", "$X.length()", "$X.isEmpty()", "$X.equals(...)", "$X == $Y"]), fixedList,
  trust(`trim|strip|toString|toLowerCase|toUpperCase|replace|replaceAll|substring|split|concat|format|formatted|join|append|valueOf|get|getOrDefault|create|decode|of|ofNullable|orElse|build|uri|fromHttpUrl|fromUriString|toUri|toUriString|path|queryParam|toBodilessEntity|body|ok|getParameter|getHeader|contains|containsKey|${JAVA_WEB}|${GUARD}`),
]);
const java = [
  java_({ id: "java-server-request-from-visitor", message: TEXT.request, about: meta(SSRF, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [...behindStart, guarded, guardedBefore], sinks: [
    call("$HTTP", JAVA_WEB, matches("$HTTP", code`(?i).*rest(template|operations|client)?$`)), argument("(RestTemplate $HTTP).$RUN($ARG, ...)", "$ARG", matches("$RUN", `^(${JAVA_WEB})$`)),
    argument("$HTTP.$VERB().uri($ARG)", "$ARG", matches("$VERB", "^(get|post|put|patch|delete|head)$")), argument("WebClient.create($ARG)"), argument("$B.baseUrl($ARG)"),
  ] }),
  java_({ id: "java-page-from-request", message: TEXT.page, about: meta(XSS, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: each(["HtmlUtils.htmlEscape(...)", "$E.escapeHtml4(...)", "$E.forHtml(...)", "$E.encodeForHTML(...)", "Jsoup.clean(...)"]), sinks: [
    { exact: true, patterns: [{ "pattern-inside": "@$MAP(..., produces = $TYPE, ...)\n$RET $M(...) { ... }" }, matches("$TYPE", "(?i).*html.*"), { pattern: "return $ARG;" }, { "focus-metavariable": "$ARG" }] },
  ] }),
];

export const dotnetRules: object[] = [...csharp, ...java];
