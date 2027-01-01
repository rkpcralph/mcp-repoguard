/** Java, C# and Go: visitor input in a dangerous place, in one function or through functions of the project in other files. */
import type { Carrier } from "./carry.ts";
import { CS_FOLLOWED, csRule } from "./dotnet.ts";
import { argument, each, GUARD, matches, meta } from "./php.ts";
import { TEXT } from "./web.ts";

const code = String.raw;
const SSRF = "Server-Side Request Forgery (SSRF)";
export interface TypedKind { id: string; message: string; about: ReturnType<typeof meta>; severity?: string; safe?: object[]; sinks: object[] }
type Make = (k: TypedKind, from?: object[], also?: string) => any;
const rule = (language: string, k: TypedKind, sources: object[], safe: object[], spread: object[] = []) => ({
  id: k.id, languages: [language], severity: k.severity ?? "ERROR", mode: "taint", message: k.message, metadata: k.about, "pattern-sources": sources, "pattern-sanitizers": [...safe, ...(k.safe ?? [])], "pattern-sinks": k.sinks, ...(spread.length ? { "pattern-propagators": spread } : {}),
});
const call = (object: string, names: string, ...more: object[]) => argument(`${object}.$RUN($ARG, ...)`, "$ARG", matches("$RUN", `^(${names})$`), ...more);
const guarded = [
  { patterns: [{ "pattern-either": [{ "pattern-inside": "if (<... $F($X, ...) ...>) { ... }" }, { "pattern-inside": "if (<... $O.$F($X, ...) ...>) { ... }" }] }, matches("$F", `^${GUARD}$`), { pattern: "$X" }] },
  { "by-side-effect": true, patterns: [{ "pattern-either": each(["$F($X, ...)", "$O.$F($X, ...)"]) }, matches("$F", `^${GUARD}$`), { "focus-metavariable": "$X" }] },
];
const startOnly = { patterns: [{ pattern: "$A + $B" }, { "focus-metavariable": "$B" }, matches("$A", code`(?s)^["'](https?://[^/"]+[/?#]|/[^/\\"]|\?).*`)] };

// ---- Java
const JAVA_PLAIN = code`^(?!(final\s+)?(int|long|short|byte|boolean|double|float|char|Integer|Long|Short|Byte|Boolean|Double|Float|BigDecimal|BigInteger|UUID|LocalDate|LocalDateTime|Instant|Pageable|Principal|Authentication|Model|HttpServletRe\w+|HttpSession|BindingResult|Locale)$).*`;
const JAVA_MARKS = "RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|RequestPart|QueryParam|PathParam|FormParam|HeaderParam|MatrixVariable";
const JAVA_INPUT: object[] = [
  ...["@$MARK $T $P", "@$MARK(...) $T $P"].map((p) => ({ patterns: [{ pattern: `$RET $M(..., ${p}, ...) { ... }` }, { "focus-metavariable": "$P" }, matches("$MARK", `^(${JAVA_MARKS})$`), matches("$T", JAVA_PLAIN)] })),
  { patterns: [{ pattern: "$REQ.$READ(...)" }, matches("$READ", "^(getParameter|getHeader|getQueryString|getPathInfo|getParameterValues)$")] },
];
const JAVA_GIVEN = [{ patterns: [{ pattern: "$RET $M(..., $T $GIVEN, ...) { ... }" }, { "focus-metavariable": "$GIVEN" }, matches("$T", JAVA_PLAIN)] }];
const JAVA_QUERY = "query|queryForObject|queryForList|queryForMap|queryForStream|queryForRowSet|update|execute|batchUpdate", JAVA_STATEMENT = "executeQuery|executeUpdate|executeLargeUpdate|addBatch|prepareStatement|prepareCall|createNativeQuery|createQuery|createSQLQuery|createNativeMutationQuery";
const JAVA_WEB = "getForObject|getForEntity|postForObject|postForEntity|exchange|headForHeaders|patchForObject";
const JAVA_BACK = "trim|strip|toString|toLowerCase|toUpperCase|replace|replaceAll|replaceFirst|substring|split|concat|format|formatted|join|append|insert|valueOf|get|getOrDefault|create|decode|of|ofNullable|orElse|orElseThrow|build|uri|toUri|toPath|toFile|normalize|toAbsolutePath|resolve|contains|containsKey|exec|readString|readAllBytes|readAllLines|newInputStream|newBufferedReader|lines|getRuntime|sql|getBytes|stream|toArray|asList";
const java: Make = (k, from = JAVA_INPUT, also = "") => {
  const names = `${JAVA_BACK}|${JAVA_QUERY}|${JAVA_STATEMENT}|${JAVA_WEB}|getParameter|getHeader|getQueryString|getPathInfo|getParameterValues|${GUARD}${also && `|${also}`}`;
  return rule("java", k, from, [
    ...each(["Integer.parseInt(...)", "Long.parseLong(...)", "Integer.valueOf(...)", "Long.valueOf(...)", "UUID.fromString(...)", "$X.length()", "$X.size()", "$X.isEmpty()", "$X.equals(...)", "$X == $Y", "$X != $Y"]),
    { "by-side-effect": true, patterns: [{ pattern: "$LIST.$HAS($X)" }, matches("$HAS", "^(contains|containsKey)$"), matches("$LIST", code`(?i)^[\w.]*(allow|valid|permit|known|safe|white|trusted|supported)[\w.]*$`), { "focus-metavariable": "$X" }] },
    // What a function of the project returns is not what the visitor typed, but dto.getName() is.
    { exact: true, "pattern-either": [
      { patterns: [{ pattern: "$F(...)" }, matches("$F", `^(?!(${names})$)[A-Za-z_]\\w*$`)] },
      { patterns: [{ pattern: "$O.$M(...)" }, { "pattern-not": "$O.$M()" }, matches("$M", `^(?!(${names})$).*`)] },
      { patterns: [{ pattern: "$O.$M()" }, matches("$M", code`^(?!(${names}|get[A-Z]\w*|[a-z]\w*)$).*`)] },
    ] },
  ], [{ patterns: [{ pattern: "$SB.append($X)" }], from: "$X", to: "$SB" }]);
};
const DB = code`(?i).*(jdbc|template|sql|db|conn|con|stmt|statement|session|entitymanager|em|handle|jdbi|dsl)\w*(\(.*\))?$`;
const JAVA: TypedKind[] = [
  { id: "java-sql-from-request", message: TEXT.sql, about: meta("SQL Injection", "HIGH", "MEDIUM"), sinks: [call("$DB", JAVA_QUERY, matches("$DB", DB)), call("$DB", JAVA_STATEMENT), argument("$DB.sql($ARG)", "$ARG", matches("$DB", DB))] },
  { id: "java-command-from-request", message: TEXT.command, about: meta("Command Injection", "HIGH", "MEDIUM"), sinks: [
    argument("$R.exec($ARG, ...)", "$ARG", matches("$R", code`(?i).*(runtime|\brt|\br)\w*(\(\))?$`)), argument("new ProcessBuilder($ARG)"), argument('new ProcessBuilder($SH, $C, $ARG, ...)', "$ARG", matches("$C", code`^"(-c|/c|-Command)"$`)),
  ] },
  { id: "java-file-name-from-request", message: TEXT.file, about: meta("Path Traversal", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: each(["FilenameUtils.getName(...)", "$X.getFileName()", "$X.getName()"]), sinks: [
    ...["File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "FileSystemResource"].map((c) => argument(`new ${c}($ARG, ...)`)), argument("new File($DIR, $ARG)"),
    ...["Paths.get", "Path.of"].flatMap((f) => [argument(`${f}($ARG, ...)`), argument(`${f}($DIR, ..., $ARG, ...)`)]), argument("$DIR.resolve($ARG)"),
  ] },
  { id: "java-request-from-visitor", message: TEXT.request, about: meta(SSRF, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [startOnly, ...guarded], sinks: [
    call("$HTTP", JAVA_WEB, matches("$HTTP", code`(?i).*(rest|template|client|http|web)\w*(\(.*\))?$`)), argument("new URL($ARG)"), argument("WebClient.create($ARG)"), argument("$HTTP.$VERB().uri($ARG)", "$ARG", matches("$VERB", "^(get|post|put|patch|delete|head)$")), argument("HttpRequest.newBuilder(URI.create($ARG))"), argument("HttpRequest.newBuilder().uri(URI.create($ARG))"),
  ] },
];

// ---- Go
const GO_PLAIN = code`^(?!\*?(u?int(8|16|32|64)?|float(32|64)|bool|byte|rune|error|context\.Context|uuid\.UUID|time\.\w+|http\.\w+|gin\.\w+|echo\.\w+|fiber\.\w+|sql\.\w+|\w*\.?(DB|Tx|Pool|Conn|Logger|Client))$).*`;
const GO_REQUEST = code`^(r|req|request|(c|ctx|gc|context)\.(Request|Request\(\)))$`, GO_CTX = "^(c|ctx|gc|context|ginCtx)$";
const GO_INPUT: object[] = [
  { patterns: [{ "pattern-either": each(["$REQ.URL", "$REQ.Header", "$REQ.Form", "$REQ.PostForm", "$REQ.Body", "$REQ.RequestURI", "$REQ.Host"]) }, matches("$REQ", GO_REQUEST)] },
  { patterns: [{ pattern: "$REQ.$READ(...)" }, matches("$REQ", GO_REQUEST), matches("$READ", "^(FormValue|PostFormValue|PathValue|Cookie|UserAgent|Referer)$")] },
  ...each(["mux.Vars(...)", "chi.URLParam(...)", "chi.URLParamFromCtx(...)"]),
  { patterns: [{ pattern: "$C.$READ(...)" }, matches("$C", GO_CTX), matches("$READ", "^(Param|Params|Query|DefaultQuery|QueryArray|GetQuery|PostForm|DefaultPostForm|GetPostForm|GetHeader|FormValue|QueryParam|QueryParams|Cookie|Cookies|GetRawData|BodyRaw|Body|OriginalURL)$")] },
  // c.ShouldBindJSON(&body) and json.NewDecoder(r.Body).Decode(&body) fill a variable with what the visitor sent.
  { "by-side-effect": true, patterns: [{ pattern: "$C.$BIND(&$X, ...)" }, matches("$C", GO_CTX), matches("$BIND", "^((Should)?Bind(JSON|Query|Uri|XML|YAML|Form|Header|With)?|BodyParser|QueryParser|ParamsParser)$"), { "focus-metavariable": "$X" }] },
  { "by-side-effect": true, patterns: [{ pattern: "json.NewDecoder($REQ.Body).Decode(&$X)" }, matches("$REQ", GO_REQUEST), { "focus-metavariable": "$X" }] },
];
const GO_GIVEN = [{ patterns: [{ "pattern-either": each(["func $M(..., $GIVEN $T, ...) { ... }", "func ($SELF $OWN) $M(..., $GIVEN $T, ...) { ... }"]) }, { "focus-metavariable": "$GIVEN" }, matches("$T", GO_PLAIN)] }];
const GO_BACK = "Sprintf|Sprint|Sprintln|TrimSpace|Trim|TrimLeft|TrimRight|TrimPrefix|TrimSuffix|ToLower|ToUpper|Title|Replace|ReplaceAll|Split|SplitN|Fields|Join|Repeat|Get|Values|Query|QueryUnescape|PathUnescape|Clean|Abs|FromSlash|ToSlash|String|Bytes|ReadAll|Parse|ParseRequestURI|WriteString|append|string|Cut|Unquote|DecodeString|EncodeToString|copy|Getenv", GO_LOOKED_FOR = `QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Prepare|PrepareContext|Raw|Select|Where|Order|Having|Group|Queryx|QueryRowx|NamedExec|NamedQuery|MustExec|Or|Not|Joins|Command|CommandContext|Output|Run|Open|OpenFile|ReadFile|ReadDir|Create|WriteFile|Remove|RemoveAll|Mkdir|MkdirAll|Rename|ServeFile|File|SendFile|Head|Post|PostForm|NewRequest|NewRequestWithContext|Redirect|${"FormValue|PostFormValue|PathValue|Cookie|UserAgent|Referer|Vars|URLParam|URLParamFromCtx|Param|Params|DefaultQuery|QueryArray|GetQuery|PostForm|DefaultPostForm|GetPostForm|GetHeader|QueryParam|QueryParams|Cookies|GetRawData|BodyRaw|Body|OriginalURL"}`;
const go: Make = (k, from = GO_INPUT, also = "") => {
  const names = `${GO_BACK}|${GO_LOOKED_FOR}|${GUARD}${also && `|${also}`}`;
  return rule("go", k, from, [
    ...each(["strconv.Atoi(...)", "strconv.ParseInt(...)", "strconv.ParseUint(...)", "strconv.ParseFloat(...)", "strconv.ParseBool(...)", "strconv.Itoa(...)", "uuid.Parse(...)", "uuid.MustParse(...)", "url.QueryEscape(...)", "url.PathEscape(...)", "len(...)", "int(...)", "int64(...)", "$X == $Y", "$X != $Y"]),
    { patterns: [{ pattern: "$LIST[$KEY]" }, { "focus-metavariable": "$KEY" }] },
    { exact: true, "pattern-either": [
      { patterns: [{ pattern: "$F(...)" }, matches("$F", code`^(?!(${names})$)[A-Za-z_]\w*$`)] },
      { patterns: [{ pattern: "$O.$M(...)" }, matches("$M", `^(?!(${names})$).*`)] },
    ] },
  ]);
};
const GO_DB = code`(?i).*(db|tx|conn|pool|sql|store|repo|orm|pg|database|session)\w*(\(.*\))?$`, GO_CONTEXT = code`(?i)^(\w*ctx|.*context.*)$`;
const SHELL = code`^"(-c|/c|-Command|-lc)"$`;
const GO: TypedKind[] = [
  { id: "go-sql-from-request", message: TEXT.sql, about: meta("SQL Injection", "HIGH", "MEDIUM"), sinks: [
    call("$DB", "Query|QueryRow|Exec|Prepare|Raw|Queryx|QueryRowx|MustExec|Order|Group", matches("$DB", GO_DB)),
    // With an object, or with values behind a fixed condition, these are safe.
    call("$DB", "Where|Having|Or|Not|Joins", matches("$DB", GO_DB), matches("$ARG", code`(?is).*(["\x60]\s*\+|\+\s*["\x60]|sprintf\().*|^\w*(query|sql|clause)\w*$`)),
    argument("$DB.$RUN($CTX, $ARG, ...)", "$ARG", matches("$RUN", "^(Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|PrepareContext|Prepare)$"), matches("$CTX", GO_CONTEXT)),
    argument("$DB.$RUN($INTO, $ARG, ...)", "$ARG", matches("$RUN", "^(Get|Select)$"), matches("$INTO", "^&.*")),
  ] },
  { id: "go-command-from-request", message: TEXT.command, about: meta("Command Injection", "HIGH", "MEDIUM"), sinks: [
    argument("exec.Command($ARG, ...)"), argument("exec.CommandContext($CTX, $ARG, ...)"), argument("exec.Command($SH, $C, $ARG, ...)", "$ARG", matches("$C", SHELL)), argument("exec.CommandContext($CTX, $SH, $C, $ARG, ...)", "$ARG", matches("$C", SHELL)),
  ] },
  { id: "go-file-name-from-request", message: TEXT.file, about: meta("Path Traversal", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: each(["filepath.Base(...)", "path.Base(...)"]), sinks: [
    call("$OS", "Open|OpenFile|ReadFile|ReadDir|Create|WriteFile|Remove|RemoveAll|Mkdir|MkdirAll|Rename", matches("$OS", "^(os|ioutil)$")), argument("http.ServeFile($W, $R, $ARG)"), argument("$C.$RUN($ARG, ...)", "$ARG", matches("$C", GO_CTX), matches("$RUN", "^(File|SendFile)$")),
  ] },
  { id: "go-server-request-from-visitor", message: TEXT.request, about: meta(SSRF, "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [startOnly, { patterns: [{ pattern: "fmt.Sprintf($A, ...)" }, matches("$A", code`^["\x60](https?://[^/%"]+[/?#]|/[^/%"])`)] }, ...guarded.slice(1)], sinks: [
    call("$HTTP", "Get|Head|Post|PostForm", matches("$HTTP", code`^(http|(\w+\.)*\w*([cC]lient|resty)\w*)$`)), argument("http.NewRequest($M, $ARG, ...)"), argument("http.NewRequestWithContext($C, $M, $ARG, ...)"),
  ] },
  { id: "go-redirect-from-request", message: TEXT.redirect, about: meta("Open Redirect", "MEDIUM", "MEDIUM"), severity: "WARNING", safe: [startOnly, ...guarded.slice(1)], sinks: [argument("http.Redirect($W, $R, $ARG, ...)"), argument("$C.Redirect($CODE, $ARG)", "$ARG", matches("$C", GO_CTX))] },
];
/** These say nothing useful when a function only hands the value on. */
const followed = (list: TypedKind[]) => list.filter((k) => !/redirect/.test(k.id));

// ---- C#, whose own rules are in dotnet.ts
const CS_PLAIN = code`^(?!(int|long|short|byte|uint|ulong|bool|decimal|double|float|char|Guid|DateTime|DateTimeOffset|DateOnly|TimeSpan|CancellationToken|HttpContext|HttpRequest|HttpResponse)\??$).*`;
const CS_GIVEN = [{ patterns: [{ "pattern-either": each(["$RET $M(..., $T $GIVEN, ...) { ... }", "$RET $M(..., $T $GIVEN, ...) => $E;", "async $RET $M(..., $T $GIVEN, ...) { ... }"]) }, { "focus-metavariable": "$GIVEN" }, matches("$T", CS_PLAIN)] }];

const LANGUAGES: { of: RegExp; kinds: TypedKind[]; make: Make; given: object[] }[] = [
  { of: /^java-/, kinds: JAVA, make: java, given: JAVA_GIVEN }, { of: /^go-/, kinds: followed(GO), make: go, given: GO_GIVEN }, { of: /^cs-/, kinds: CS_FOLLOWED, make: csRule, given: CS_GIVEN },
];
/** Inside one function. */
export const typedRules: object[] = [...JAVA.map((k) => java(k)), ...GO.map((k) => go(k))];
/** The functions that put one of their parameters in a dangerous place. */
export const typedCarrierRules = () => JSON.stringify({ rules: LANGUAGES.flatMap((l) => l.kinds.map((k) => ({ ...l.make(k, l.given), severity: "INFO", message: "$GIVEN" }))) });
/** Calls of those functions. `given`: with a parameter of the function around it. The number at the end of the id is the place in the list. */
export const typedCallRules = (carriers: Carrier[], given: boolean) => JSON.stringify({ rules: carriers.map((c, n) => {
  const l = LANGUAGES.find((l) => l.of.test(c.kind))!, k = l.kinds.find((k) => k.id === c.kind)!, before = Array.from({ length: c.at }, (_, i) => `$A${i}, `).join("");
  return { ...l.make({ ...k, sinks: [argument(`${c.name}(${before}$ARG, ...)`), argument(`$O.${c.name}(${before}$ARG, ...)`), ...(l.of.test("cs-") ? [argument(`${c.name}(..., ${c.param}: $ARG, ...)`), argument(`$O.${c.name}(..., ${c.param}: $ARG, ...)`)] : [])] }, given ? l.given : undefined, c.name), id: `${c.kind}-${n}`, message: given ? "$GIVEN" : `${k.message} It goes there through ${c.name}() in ${c.file}.`, metadata: { ...k.about, confidence: "MEDIUM" } };
}) });
export const readsTyped = (file: string, text: string) =>
  /\.java$/i.test(file) ? new RegExp(`@(${JAVA_MARKS})\\b|\\bgetParameter\\(|\\bgetHeader\\(|\\bgetQueryString\\(`).test(text)
  : /\.cs$/i.test(file) ? /\bController(Base)?\b|\[ApiController\]|\bPageModel\b|\.Map(Get|Post|Put|Patch|Delete)\(|\b[Rr]equest\.(Query|Form|Headers|Cookies|RouteValues|Params)\b/.test(text)
  : /\.go$/i.test(file) && /\bhttp\.Request\b|\b(gin|echo|fiber)\.(Context|Ctx)\b/.test(text);
