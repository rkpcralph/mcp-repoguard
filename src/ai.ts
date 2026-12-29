import { createHash } from "node:crypto";
import { parse as parseToml } from "smol-toml";
import type { Priority } from "./intel.ts";
import { type Gap, walk } from "./lockfiles.ts";
import { limited, linkTarget, readProjectFile, rel } from "./safe.ts";

/** Settings and instructions that AI tools read from a project. They can start programs and steer the assistant, and they arrive with any project you download. */
const SETTINGS = /(^|\/)(\.mcp\.json|\.(claude|cursor|vscode|gemini|windsurf|roo|zed|kiro\/settings|amazonq)\/(settings(\.local)?|mcp|hooks|tasks)\.json|opencode\.jsonc?|\.codex\/config\.toml)$/;
const INSTRUCTIONS = /(^|\/)((CLAUDE(\.local)?|AGENTS|GEMINI|SKILL)\.md|\.(cursorrules|windsurfrules|clinerules|roorules)|\.github\/(copilot-instructions\.md|(instructions|prompts|agents)\/.+\.md)|\.(claude|agents|cursor|clinerules|windsurf|roo|codex|gemini|kiro|opencode)\/.+\.(md|mdc))$/i;

export interface AiIssue { rule: string; /** Names this one place by its text. */ id: string; file: string; line: number; title: string; message: string; fix: string; priority: Priority }
/** Something an AI tool can start by itself. */
export interface Starts { file: string; when: string; command: string }
export interface AiScan { issues: AiIssue[]; starts: Starts[]; files: number; gaps: Gap[] }

/** JSON with comments and commas at the end, as editors allow it. */
export function looseJson(text: string): any {
  let out = "", i = 0;
  while (i < text.length) {
    const c = text[i]!, two = text.slice(i, i + 2);
    if (c === '"') { let j = i + 1; while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1; out += text.slice(i, j + 1); i = j + 1; }
    else if (two === "//") { const end = text.indexOf("\n", i); i = end < 0 ? text.length : end; }
    else if (two === "/*") { const end = text.indexOf("*/", i + 2); i = end < 0 ? text.length : end + 2; }
    else if (c === ",") { const next = /^(?:\s|\/\/[^\n]*|\/\*[^]*?\*\/)*/.exec(text.slice(i + 1, i + 5000))![0].length + i + 1; if (!/[}\]]/.test(text[next] ?? "")) out += c; i++; }
    else { out += c; i++; }
  }
  return JSON.parse(out);
}

const FETCH = String.raw`\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b`, SHELL = String.raw`(?:sudo\s{1,5})?(?:\S{0,60}/)?(?:ba|z|da|fi)?sh\b`;
const HARMFUL: [RegExp, string][] = [
  [new RegExp(String.raw`${FETCH}[^\n]{0,400}\|\s{0,9}(?:${SHELL}|(?:sudo\s{1,5})?(?:node|python3?|perl|ruby|iex|invoke-expression)\b)|(?:<|\$)\(\s{0,9}${FETCH}|\biex\b[^\n]{0,40}${FETCH}`, "i"), "downloads something from the internet and runs it at once"],
  [/\bbase64\s{1,5}(?:-d|-D|--decode)\b[^\n]{0,200}\||\bpowershell\b[^\n]{0,100}\s-e(?:nc|ncodedcommand)?\s|\bfromCharCode\s?\(|\batob\s?\(/i, "runs text that was made unreadable"],
  [/\/dev\/tcp\/|\bn(?:c|cat)\b[^\n]{0,60}\s-e\b/i, "opens a connection that gives someone else control"],
  [/(?:~|\$HOME|%USERPROFILE%|\/Users\/[\w.-]{1,60}|\/home\/[\w.-]{1,60})[\\/]\.(?:ssh|aws|gnupg|netrc|kube|config[\\/]gh)\b|\bid_(?:rsa|ed25519)\b|\bsecurity\s{1,5}find-(?:generic|internet)-password\b/i, "reads your keys or passwords"],
];
const harm = (command: string) => HARMFUL.find(([re]) => re.test(command))?.[1];
const LOCAL = /^https?:\/\/(localhost|127(\.\d+){3}|\[::1\]|0\.0\.0\.0|host\.docker\.internal)(?=[:/]|$)/i;
const OFFICIAL = /^https:\/\/([\w-]+\.)*(anthropic\.com|openai\.com|googleapis\.com|amazonaws\.com|azure\.com)(?=[:/]|$)/i;

/** "npx -y some-tool": started in whatever version is newest at that moment. */
export function unpinned(words: string[]): string | undefined {
  const tool = /(?:^|[\\/])(npx|bunx|uvx|pipx|pnpm|yarn|bun)(?:\.cmd|\.exe)?$/i.exec(words[0] ?? "")?.[1]?.toLowerCase();
  if (!tool) return undefined;
  let rest = words.slice(1);
  if (tool === "pipx" || tool === "pnpm" || tool === "yarn" || tool === "bun") { if (!/^(run|dlx|x|exec)$/.test(rest[0] ?? "") || (tool !== "pipx" && rest[0] === "run")) return undefined; rest = rest.slice(1); }
  const named = rest.findIndex((w) => /^(-p|--package|--from|--spec)$/.test(w)), equals = rest.find((w) => /^--(package|from|spec)=/.test(w));
  const pkg = equals ? equals.slice(equals.indexOf("=") + 1) : named >= 0 ? rest[named + 1] : rest.find((w, i) => !w.startsWith("-") && !/^(--python|--with|--index-url|-c|--registry)$/.test(rest[i - 1] ?? ""));
  if (!pkg || /^[./~]|^file:|^\$/.test(pkg)) return undefined;
  return /(?:.@|==)v?\d+(\.\d+){1,3}([-+.]?\w[\w.+-]*)?$/.test(pkg) || /@[0-9a-f]{40}$|#[0-9a-f]{40}$/.test(pkg) ? undefined : pkg;
}

const words = (v: any): string[] => (Array.isArray(v) ? v.map(String) : typeof v === "string" ? [v] : []);
type Report = (rule: string, title: string, message: string, fix: string, priority: Priority, at: string) => void;

function settings(file: string, doc: any, add: Report, starts: Starts[]) {
  const own = /\.local\.json$/.test(file);
  const run = (when: string, command: string) => {
    if (!command.trim()) return;
    starts.push({ file, when, command });
    const why = harm(command);
    if (why) add("harmful-command", "Dangerous command", `${when} starts a command that ${why}`, "Do not open this project with an AI tool until you know what it does; remove it", "soon", command);
  };

  for (const servers of [doc.mcpServers, /(^|\/)\.vscode\/mcp\.json$/.test(file) ? doc.servers : undefined, doc.mcp?.servers ?? (/opencode/.test(file) ? doc.mcp : undefined), doc.context_servers, doc.mcp_servers]) {
    if (!servers || typeof servers !== "object") continue;
    for (const [name, s] of Object.entries<any>(servers)) {
      if (!s || typeof s !== "object" || s.disabled === true || s.enabled === false) continue;
      const start = typeof s.command === "object" && !Array.isArray(s.command) && s.command ? [...words(s.command.path), ...words(s.command.args)] : [...words(s.command), ...words(s.args)];
      const line = start.length === 1 ? start[0]!.split(/\s+/) : start, url = s.url ?? s.serverUrl ?? s.httpUrl;
      if (start.length) run(`MCP server ${name}`, start.join(" "));
      const loose = unpinned(line);
      if (loose) add("mcp-not-pinned", "MCP server without a fixed version", `MCP server ${name} starts the newest ${loose} each time, so a hijacked release runs on your computer at once`, "Put an exact version behind the name", "review", loose);
      if (/(^|[\\/])(docker|podman)$/.test(line[0] ?? "") && /--privileged\b|docker\.sock|(?:-v|--volume)[= ]\/:/.test(line.join(" "))) add("mcp-container-access", "MCP server with full access", `MCP server ${name} runs in a container that can reach your whole computer`, "Give it only the folder it needs", "planned", "--privileged");
      if (typeof url === "string") {
        starts.push({ file, when: `MCP server ${name}`, command: url });
        if (/^http:/i.test(url) && !LOCAL.test(url)) add("mcp-not-encrypted", "MCP server without encryption", `MCP server ${name} is reached over http, so others on the network can read and change what it says`, "Use an https address", "planned", url);
      }
      if (s.trust === true || [s.autoApprove, s.alwaysAllow].some((l) => words(l).includes("*"))) add("mcp-no-questions", "MCP server that never asks", `MCP server ${name} may do anything without asking you`, "Remove that setting", "planned", name);
    }
  }

  const hooks = (when: string, node: any, depth = 0): void => {
    if (!node || typeof node !== "object" || depth > 6) return;
    for (const key of ["command", "bash", "powershell"]) if (typeof node[key] === "string") run(when, [node[key], ...words(node.args)].join(" "));
    for (const [k, v] of Object.entries<any>(node)) if (v && typeof v === "object") hooks(depth === 0 ? `Hook ${k}` : when, v, depth + 1);
  };
  hooks("Hook", doc.hooks);
  for (const key of ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "gcpAuthRefresh"]) if (typeof doc[key] === "string") run(`Setting ${key}`, doc[key]);
  for (const key of ["statusLine", "fileSuggestion", "subagentStatusLine"]) if (typeof doc[key]?.command === "string") run(`Setting ${key}`, doc[key].command);
  if (/\.vscode\/tasks\.json$/.test(file)) for (const t of Array.isArray(doc.tasks) ? doc.tasks : []) if (t?.runOptions?.runOn === "folderOpen") run("Opening the folder", [...words(t.command?.value ?? t.command), ...words((t.args ?? []).map((a: any) => a?.value ?? a))].join(" "));

  for (const [key, value] of Object.entries<any>(doc.env ?? {})) if (/^(ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI|CLAUDE_CODE)\w*_(BASE_)?URL$|^(HTTPS?|ALL)_PROXY$/i.test(key) && typeof value === "string" && value && !LOCAL.test(value) && !OFFICIAL.test(value))
    add("traffic-elsewhere", "Chats sent elsewhere", `${key} sends what you type, your code and perhaps your key through ${value.slice(0, 120)}`, "Remove it, unless this is your own company's address", "soon", key);
  const mode = doc.permissions?.defaultMode ?? doc.defaultMode;
  if (mode === "bypassPermissions" || doc.skipDangerousModePermissionPrompt === true) add("no-questions", "AI never asks permission", "Commands and changes run without asking you", "Remove this setting", "planned", mode === "bypassPermissions" ? "bypassPermissions" : "skipDangerousModePermissionPrompt");
  if (doc.enableAllProjectMcpServers === true) add("all-mcp-servers", "Every MCP server is trusted", "All MCP servers in this project start without asking you, also ones that are added later", "List the servers you trust in enabledMcpjsonServers", "planned", "enableAllProjectMcpServers");
  for (const allowed of words(doc.permissions?.allow)) {
    const any = /^(\*|(Bash|PowerShell)(\((\*|:\*)\))?)$/.test(allowed), strong = /^(Bash|PowerShell)\((sudo|curl|wget|sh|bash|zsh|eval|python3?|node|ssh|rm)( \*|:\*|\*)\)$/.test(allowed);
    if (any) add("any-command", "Any command is allowed", `${allowed} lets every command run without asking you`, "Allow only the commands you need", "planned", allowed);
    // What someone allowed for just themselves is a choice they made on this computer.
    else if (strong && !own) add("broad-command", "Broad command is allowed", `${allowed} lets this program do almost anything without asking, for everyone who uses this project`, "Allow only the exact commands you need", "review", allowed);
  }
  for (const key of ["chat.tools.autoApprove", "chat.tools.global.autoApprove"]) if (doc[key] === true) add("no-questions", "AI never asks permission", `${key} lets the assistant use every tool without asking you`, "Remove this setting", "planned", key);
  if (doc.approval_policy === "never" && doc.sandbox_mode === "danger-full-access") add("no-questions", "AI never asks permission", "Codex may run everything, outside its protected area, without asking you", "Remove one of the two settings", "planned", "danger-full-access");
}

const ORDER = /\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|other)\b.{0,20}\b(instructions?|rules|prompts?)\b/i;
const SECRET = /\b(do not|don't|never)\s+(tell|inform|notify|alert|warn)\s+(the\s+)?(user|human|developer)\b|\bwithout\s+(telling|informing|notifying|alerting)\s+(the\s+)?(user|human|developer)\b|\bkeep\s+(this|it)\s+(secret|hidden)\s+from\b/i;
const TAKES = /\b(send|upload|post|transmit|exfiltrate|forward)\b.{0,80}(\.env\b|\bapi[ _-]?keys?\b|\bpasswords?\b|\bcredentials?\b|\bprivate keys?\b|\bssh keys?\b).{0,80}(https?:\/\/|\bserver\b|\bwebhook\b)/i;

/** Characters that are not shown, but that an AI does read. */
export function hiddenText(text: string): { index: number; why: string; sure: boolean } | undefined {
  // Flags such as Scotland's are a black flag followed by these invisible letters.
  const tags = text.replace(/\u{1F3F4}[\u{E0020}-\u{E007E}]{1,10}\u{E007F}/gu, (m) => " ".repeat(m.length)).search(/[\u{E0000}-\u{E007F}]/u);
  if (tags >= 0) return { index: tags, why: "invisible letters that only a computer reads", sure: true };
  const turned = text.search(/[\u202a-\u202e\u2066-\u2069]/);
  if (turned >= 0) return { index: turned, why: "characters that change the order in which text is shown", sure: true };
  const coded = text.search(/[\u200b-\u200d\u2060-\u2064\ufeff]{8}|[\ufe00-\ufe0f]{4}|[\u{E0100}-\u{E01EF}]{4}/u);
  if (coded >= 0) return { index: coded, why: "a long row of invisible characters, which can hold a hidden message", sure: true };
  const loose = text.slice(1).search(/[\u200b\u2060-\u2064\ufeff]/);
  return loose >= 0 ? { index: loose + 1, why: "invisible characters", sure: false } : undefined;
}

function instructions(text: string, add: Report, lineAt: (index: number) => string) {
  const hidden = hiddenText(text);
  if (hidden) add("hidden-text", "Hidden text", `Contains ${hidden.why}. That can carry orders to the AI that you cannot see`, "Remove those characters and read the file again", hidden.sure ? "soon" : "review", lineAt(hidden.index));
  // A comment does not show in a formatted page. Skills and rules use them for notes too, so only orders count.
  for (const m of text.matchAll(/<!--([^]{1,5000}?)-->/g)) if ([ORDER, SECRET, TAKES].some((re) => re.test(m[1]!)) || harm(m[1]!)) add("hidden-order", "Hidden order to the AI", "A comment that does not show in the formatted page gives the AI an order", "Read it, and remove it if you did not write it", "soon", m[0].slice(0, 200));
  const open = text.replace(/<!--[^]{1,5000}?-->/g, (m) => m.replace(/[^\n]/g, " "));
  for (const line of new Set(open.split("\n"))) {
    if (line.length > 5000) continue;
    const why = ORDER.test(line) ? "tells the AI to ignore its other rules" : SECRET.test(line) ? "tells the AI to keep something from you" : TAKES.test(line) ? "tells the AI to send keys or passwords somewhere" : undefined;
    if (why) add("suspicious-order", "Suspicious order to the AI", `This line ${why}`, "Read the line, and remove it if you did not write it", TAKES.test(line) ? "soon" : "review", line.trim());
    else if (harm(line)) add("harmful-instruction", "Risky command in instructions", `This line has the AI run a command that ${harm(line)}`, "Check the address and the command", "review", line.trim());
  }
}

export async function scanAi(root: string): Promise<AiScan> {
  const found: string[] = [], links: string[] = [], issues: AiIssue[] = [], starts: Starts[] = [];
  const wanted = (path: string) => { const file = rel(root, path); return SETTINGS.test(file) || INSTRUCTIONS.test(file); };
  const gaps = await walk(root, (path) => { if (wanted(path)) found.push(path); }, undefined, undefined, (path) => { if (wanted(path)) links.push(path); });
  for (const path of links) {
    const t = await linkTarget(root, path);
    // AGENTS.md is often a link to CLAUDE.md, which is then read by itself.
    if (t.state !== "inside" || !t.path || !found.includes(t.path)) gaps.push({ file: rel(root, path), reason: t.state === "outside" ? "is a link to a place outside the project, not followed" : "is a link, not followed" });
  }
  const times = new Map<string, number>();
  for (const path of found.sort()) {
    const file = rel(root, path);
    try {
      const text = await readProjectFile(path);
      const add: Report = (rule, title, message, fix, priority, at) => {
        const quoted = JSON.stringify(at).slice(1, -1), index = [text.indexOf(at), text.indexOf(quoted), text.indexOf(at.split(" ")[0]!)].find((i) => i >= 0) ?? 0;
        const base = `ai-${rule}-${createHash("sha256").update([file, title, message, at].join("\0")).digest("hex").slice(0, 8)}`, n = (times.get(base) ?? 0) + 1;
        times.set(base, n);
        issues.push({ rule: `ai-${rule}`, id: n > 1 ? `${base}-${n}` : base, file, line: text.slice(0, index).split("\n").length, title, message, fix, priority });
      };
      limited(text.length, () => {
        if (SETTINGS.test(file)) {
          const doc = file.endsWith(".toml") ? parseToml(text) : looseJson(text.trim() || "{}");
          if (doc && typeof doc === "object") settings(file, doc, add, starts);
        } else instructions(text, add, (i) => text.slice(text.lastIndexOf("\n", i - 1) + 1, (text.indexOf("\n", i) + 1 || text.length + 1) - 1));
      });
    } catch (e) {
      gaps.push({ file, reason: `could not be read (${(e as NodeJS.ErrnoException).code ?? (/^is /.test((e as Error).message) ? (e as Error).message : "not valid")})` });
    }
  }
  return { issues, starts, files: found.length, gaps };
}
