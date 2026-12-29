import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, open, readFile, realpath } from "node:fs/promises";
import { decode, limited, linkTarget, onlyInside, plain, rel } from "./safe.ts";
import { basename, dirname, join, resolve, sep } from "node:path";
import { promisify } from "node:util";
import { mapLimit } from "./http.ts";
import { git as gitProgram } from "./programs.ts";
import { type Gap, walk } from "./lockfiles.ts";

const run = promisify(execFile);
export const TEST_FILE = /(^|\/)(tests?|__tests__|specs?|fixtures)\/|(^|\/)(test_[^/]*|[^/]*[._]test|[^/]*\.spec|conftest)\.\w+$/i;
const NAMED = String.raw`(?:password|passwd|passphrase|secret|token|(?:api|access|secret|private|encryption|app)[_-]?key)`;
/** A credential recognized by its name instead of its shape. */
const CREDENTIAL = "Hardcoded credential";
/** The third field limits a rule to settings files, where a value needs no quotes. In program code the same text is usually a variable. */
const RULES: [string, RegExp, "settings"?][] = [
  ["Private key", /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g],
  ["AWS access key", /\b(?:AKIA|ASIA)[A-Z2-7]{16}\b/g],
  ["GitHub token", /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/g],
  ["GitLab token", /\bglpat-[\w-]{20,}/g],
  ["Slack token", /\bxox[abposr]-[A-Za-z0-9-]{20,}/g],
  ["Stripe live key", /\b[sr]k_live_[A-Za-z0-9]{20,}/g],
  ["Google API key", /\bAIza[\w-]{35}/g],
  ["Anthropic key", /\bsk-ant-[\w-]{30,}/g],
  ["OpenAI key", /\bsk-(?:proj|svcacct)-[\w-]{30,}/g],
  ["npm token", /\bnpm_[A-Za-z0-9]{36}\b/g],
  ["Azure storage key", /AccountKey=[A-Za-z0-9+/]{80,}={0,2}/g],
  ["Password in URL", /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@"'<>]+:([^\s:/@"'<>]{6,})@[\w.-]+/g],
  ["SendGrid key", /\bSG\.[\w-]{22}\.[\w-]{43}/g],
  ["Hugging Face token", /\bhf_[A-Za-z0-9]{34,}\b/g],
  ["Stripe webhook secret", /\bwhsec_[A-Za-z0-9+/]{32,}/g],
  ["Google OAuth secret", /\bGOCSPX-[\w-]{28}/g],
  ["PyPI token", /\bpypi-AgEIcHlwaS5vcmc[\w-]{50,}/g],
  ["DigitalOcean token", /\bdo[opr]_v1_[a-f0-9]{64}\b/g],
  ["Shopify token", /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g],
  ["Slack webhook", /\bhooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,}/g],
  [CREDENTIAL, new RegExp(String.raw`${NAMED}["']?\s*(?:=>|[:=])\s*["']([^\s"']{8,})["']`, "gi")],
  [CREDENTIAL, new RegExp(String.raw`\bdefine\s{0,9}\(\s{0,9}["']\w{0,60}${NAMED}["']\s{0,9},\s{0,9}["']([^\s"']{8,})["']`, "gi")],
  [CREDENTIAL, new RegExp(String.raw`^[ \t]{0,80}(?:export[ \t]{1,9}|-[ \t]{1,9})?[\w.-]{0,80}${NAMED}[ \t]{0,20}[:=][ \t]{0,20}([^\s"'#][^\s"']{7,})[ \t]{0,80}(?:#.*)?\r?$`, "gim"), "settings"],
];
const PLACEHOLDER = /example|placeholder|change.?me|your[_-]|dummy|xxxx|\*\*\*|<.+>|&lt;.+&gt;|\$\{|\{\{|\$\(|process\.env|os\.environ|^\$|%[({s]/i;
/** Values that name something instead of being a secret: a plain word, or a constant such as DB_PASSWORD_KEY. */
const NOT_A_SECRET = /^(pass(word|wd)?|secret|admin|user(name)?|root|test|token)\d{0,4}$|^[A-Z]+(_[A-Z]+)+$/;
const SETTINGS = /^\.env(\..+)?$|\.(env|properties|ini|conf|cfg|cnf|ya?ml)$|^\.(npmrc|pypirc)$|^credentials$/i;
/** Values without quotes that point at a secret kept elsewhere, or are not one: YAML references, encrypted values, web addresses, files. */
const REFERENCE = /^([*&!|>[{(]|ENC[[(]|vault:|arn:|https?:|(env|file|secret|ref|op):)|^\.{0,2}(\/[\w.-]+){2,}$/i;
/** Words with at most a short number, such as my-app-secret-v2: in YAML that is the name of a secret. */
const NAME_LIKE = /^[a-z]+(?:[-_./:][a-z]+|[-_./:]?v?\d{1,4})*$/i;

/** Judges a value found by its name. Short ones must look made up, because labels and field names are short too. */
function credible(value: string, file: string, unquoted: boolean): boolean {
  if (unquoted && (REFERENCE.test(value) || (/\.ya?ml$/i.test(file) && NAME_LIKE.test(value)))) return false;
  if (value.length >= 12) return entropy(value) >= 3.3;
  return /\d/.test(value) && /[a-z]/i.test(value) && (/[^a-z0-9]/i.test(value) || (/[a-z]/.test(value) && /[A-Z]/.test(value))) && !NAME_LIKE.test(value) && entropy(value) >= 2.75;
}
const EXAMPLE_HOST = /@([\w-]+\.)*(example|invalid|test)(\.(com|org|net))?$/i;
/** Generated files: full of random-looking values, so only secrets with a recognizable shape are looked for. */
const GENERATED = /^(package-lock|npm-shrinkwrap|packages\.lock)\.json$|^(pnpm-lock\.yaml|(yarn|bun|composer|Cargo|Gemfile|poetry|uv|pdm|Pipfile|mix|pubspec|Podfile|deno|flake)\.lock|gradle\.lockfile|Package\.resolved|go\.sum|\.terraform\.lock\.hcl)$|\.min\.(js|css)$|\.map$/;
/** Above the first size a file is nearly always built by a program, so it is read like a generated one. Above the second it is skipped. */
const LARGE = 2 * 1024 * 1024, MAX_FILE = 20 * 1024 * 1024;

function entropy(s: string): number {
  const n = new Map<string, number>();
  for (const ch of s) n.set(ch, (n.get(ch) ?? 0) + 1);
  return -[...n.values()].reduce((sum, c) => sum + (c / s.length) * Math.log2(c / s.length), 0);
}

export interface Secret { file: string; line: number; rule: string; hint: string; /** Hash of the value, to recognise the same secret elsewhere. */ mark: string }

/** The matched value never leaves this function: only its length, a hash and at most a public prefix do. */
export function findSecrets(text: string, file: string): Secret[] {
  const out: Secret[] = [];
  const taken: [number, number][] = [];
  const generated = GENERATED.test(basename(file)) || text.length > LARGE, settings = SETTINGS.test(basename(file));
  for (const [rule, re, only] of RULES) {
    if ((generated && rule === CREDENTIAL) || (only && !settings)) continue;
    let line = 1, counted = 0;
    for (const m of text.matchAll(re)) {
      for (; counted < m.index; counted++) if (text.charCodeAt(counted) === 10) line++;
      let value = m[1] ?? m[0];
      if (rule !== "Private key" && PLACEHOLDER.test(value)) continue;
      if (m[1] !== undefined && NOT_A_SECRET.test(value)) continue;
      if (rule === "Password in URL" && EXAMPLE_HOST.test(m[0])) continue;
      if (rule === CREDENTIAL && !credible(value, file, !!only)) continue;
      const end = m.index + m[0].length;
      if (taken.some(([from, to]) => m.index < to && end > from)) continue;
      taken.push([m.index, end]);
      if (taken.length > 2000) return out;
      const prefix = m[1] === undefined && rule !== "Private key" && rule !== "Azure storage key" ? `${value.slice(0, /^(SG\.|hf_)/.test(value) ? 3 : 4)}…, ` : "";
      const hint = `${prefix}${value.length} chars`;
      // The first line is the same for every private key, so tell keys apart by what follows it.
      if (rule === "Private key") { const rest = text.slice(end, end + 20_000), stop = rest.indexOf("-----END"); value += (stop < 0 ? rest.slice(0, 2000) : rest.slice(0, stop)).replace(/\\[nr]|[\s"'+,]/g, ""); }
      out.push({ file, line, rule, hint, mark: createHash("sha256").update(value).digest("hex") });
    }
  }
  return out;
}

/** Git repositories inside the folder. Git itself says nothing about their contents when asked from the outside. */
export async function nestedRepos(root: string): Promise<string[]> {
  const found: string[] = [];
  await walk(root, () => {}, undefined, (dir, names) => { if (dir !== root && names.includes(".git")) found.push(dir); });
  return found.sort();
}

/** Settings that keep a repository's own configuration from starting programs or downloads. */
const SAFE_GIT = ["-c", "core.fsmonitor=false", "-c", "protocol.allow=never", "-c", "core.quotePath=false"];
const EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
/** Inside a git hook, git's own variables point at the repository being committed to; they must not redirect a question about another folder. */
const gitEnv = (): NodeJS.ProcessEnv => {
  const { GIT_DIR: _d, GIT_WORK_TREE: _w, GIT_INDEX_FILE: _i, GIT_PREFIX: _p, GIT_COMMON_DIR: _c, ...env } = process.env;
  return { ...env, GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", LC_ALL: "C" };
};

export interface Change { /** Only these files, by full path. */ exactly?: Set<string>; /** Compare with the point where this branch left another one, instead of with the last commit. */ base?: string }
export interface Changed { files: Set<string>; /** What is staged. */ index: Set<string>; since: string; /** Files whose staged version is not what is on disk: a commit would take the staged one. */ staged: { path: string; read: () => Promise<Buffer> }[] }

/**
 * Settings that switch off every filter program a repository configures. Git runs those to compare a file that was edited right after the
 * last git command, even when only names are asked for.
 */
async function withoutFilters(dir: string, env: NodeJS.ProcessEnv): Promise<NodeJS.ProcessEnv> {
  const listed = await run(gitProgram(), [...SAFE_GIT, "-C", dir, "config", "-z", "--name-only", "--get-regexp", "^filter\\."], { env, timeout: 15_000 }).catch((e) => {
    if (e.code === 1) return { stdout: "" }; // nothing configured
    throw new Error("git settings could not be read");
  });
  const out: NodeJS.ProcessEnv = { ...env };
  let n = Number(env.GIT_CONFIG_COUNT) || 0;
  for (const key of new Set(listed.stdout.split("\0").filter(Boolean))) { out[`GIT_CONFIG_KEY_${n}`] = key; out[`GIT_CONFIG_VALUE_${n}`] = /\.required$/i.test(key) ? "false" : ""; n++; }
  return { ...out, GIT_CONFIG_COUNT: String(n) };
}

/** Lists what changed, without starting anything the repository configures. */
export async function changedFiles(root: string, nested: string[], { base, exactly }: Change): Promise<Changed> {
  if (exactly) return { files: exactly, index: new Set(), staged: [], since: "the last check" };
  if (base !== undefined && !/^[\w][\w./@{}~^-]*$/.test(base)) throw new Error("that is not a valid branch or commit name");
  const out: Changed = { files: new Set(), index: new Set(), staged: [], since: base ? `the split from ${base}` : "the last commit" };
  await mapLimit([root, ...nested], 4, async (dir) => {
    // "git commit -a" and "git commit <file>" prepare the commit in a temporary index, which only this variable points to.
    const env = { ...gitEnv(), ...(dir === root && process.env.GIT_INDEX_FILE ? { GIT_INDEX_FILE: resolve(process.env.GIT_INDEX_FILE) } : {}) };
    let safe = env;
    const git = async (...args: string[]) => (await run(gitProgram(), [...SAFE_GIT, "-C", dir, ...args], { maxBuffer: 64 * 1024 * 1024, timeout: 30_000, env: safe })).stdout;
    const list = async (...args: string[]) => (await git(...args)).split("\0").filter(Boolean).map((f) => join(dir, f));
    if (!(await git("rev-parse", "--is-inside-work-tree").catch(() => ""))) throw new Error("looking at changed files only works inside a git repository");
    safe = await withoutFilters(dir, env);
    let from = (await git("rev-parse", "--verify", "--quiet", "HEAD^{commit}").catch(() => "")).trim() || EMPTY_TREE;
    if (base && dir === root) from = (await git("merge-base", base, "HEAD").catch(() => { throw new Error(`git cannot compare with ${base}; it may not exist here, or this may be a shallow clone`); })).trim();
    const diff = ["--name-only", "-z", "--relative", "--no-renames"];
    const [onDisk, staged, fresh, differs] = await Promise.all([
      list("diff-index", ...diff, from, "--"), list("diff-index", "--cached", ...diff, "--diff-filter=d", from, "--"),
      list("ls-files", "-z", "--others", "--exclude-standard"), list("diff-files", ...diff),
    ]);
    for (const f of [...onDisk, ...staged, ...fresh]) out.files.add(f);
    for (const f of staged) out.index.add(f);
    const other = new Set(differs);
    for (const path of staged) if (other.has(path)) out.staged.push({ path, read: async () => (await run(gitProgram(), [...SAFE_GIT, "-C", dir, "cat-file", "blob", `:./${rel(dir, path)}`], { encoding: "buffer", maxBuffer: MAX_FILE, timeout: 30_000, env })).stdout });
  });
  return out;
}

/** Every file that belongs to the project: what git tracks or would track, or everything on disk where there is no git. */
export async function projectFiles(root: string, nested: string[]): Promise<{ files: string[]; outsideGit: boolean; gaps: Gap[] }> {
  const gaps: Gap[] = [];
  const place = (dir: string) => rel(root, dir) || ".";
  const tracked = async (dir: string) => {
    const { stdout, stderr } = await run(gitProgram(), [...SAFE_GIT, "-C", dir, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], { maxBuffer: 64 * 1024 * 1024, timeout: 30_000, env: gitEnv() });
    for (const l of stderr.split("\n").filter(Boolean).slice(0, 5)) gaps.push({ file: place(dir), reason: `git: ${plain(l, 200)}` });
    const { inside, outside } = await onlyInside(dir, stdout.split("\0").filter(Boolean).map((f) => join(dir, f)));
    if (outside.length) gaps.push({ file: place(dir), reason: `${outside.length} path(s) listed by git lie outside the folder or have an unreadable name, skipped` });
    return inside;
  };
  const all = new Set<string>();
  let outsideGit = false;
  await mapLimit([root, ...nested], 4, async (dir) => {
    const inner = nested.filter((n) => n !== dir && n.startsWith(dir + sep));
    const own = async () => { const list: string[] = []; const missed = await walk(dir, (p) => { if (!inner.some((n) => p.startsWith(n + sep))) list.push(p); }); return { list, missed }; };
    const listed = await tracked(dir).catch(() => undefined);
    const usable = listed && (await mapLimit(listed.slice(0, 50), 16, (f) => lstat(f).then(() => true, () => false))).some(Boolean);
    if (usable) { for (const f of listed) all.add(f); return; }
    // No git here, or git knows nothing about this folder, for example because the repository around it ignores it.
    const { list, missed } = await own();
    if (!listed || list.length) outsideGit = true;
    for (const f of list) all.add(f);
    gaps.push(...missed);
  });
  // Links are not followed. One that stays inside the project leads to a file that is on the list itself.
  const files = (await mapLimit([...all], 16, async (path) => {
    const info = await lstat(path).catch(() => undefined);
    if (!info?.isSymbolicLink()) return [path];
    if ((await linkTarget(root, path)).state === "outside") gaps.push({ file: rel(root, path), reason: "is a link to a place outside the project, not followed" });
    return [];
  })).flat();
  return { files, outsideGit, gaps };
}

/** The last commit, or nothing when there is none yet. */
export const lastCommit = (root: string): Promise<string | undefined> => run(gitProgram(), [...SAFE_GIT, "-C", root, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"], { timeout: 15_000, env: gitEnv() }).then(({ stdout }) => stdout.trim() || undefined, () => undefined);
/** A file as it was in a commit, normally the last one, or nothing when it was not in there. */
export const committedText = (root: string, file: string, commit = "HEAD"): Promise<string> => run(gitProgram(), [...SAFE_GIT, "-C", root, "cat-file", "blob", `${commit}:./${file}`], { encoding: "buffer", maxBuffer: MAX_FILE, timeout: 15_000, env: gitEnv() }).then(({ stdout }) => decode(stdout), () => "");
/**
 * Only what the next commit adds: the staged files, plus the files that the same command stages. A value that the last commit already
 * holds in the same file is left out: that is old news, and would come back at every commit.
 */
export async function scanCommit(root: string, { all, paths, only }: { all: boolean; paths: string[]; only?: boolean }): Promise<{ secrets: Secret[]; scanned: number; gaps: Gap[] }> {
  const real = await realpath(root), inside = async (p: string) => { const at = await realpath(p).catch(async () => join(await realpath(dirname(p)).catch(() => dirname(p)), basename(p))); return at === real || at.startsWith(real + sep) ? at : undefined; };
  const changed = await changedFiles(real, [], {}), added = all ? [real] : (await Promise.all(paths.map(inside))).filter((p) => p !== undefined);
  const joins = (f: string) => added.some((p) => f === p || p === real || f.startsWith(p + sep));
  const onDisk = new Set([...changed.files].filter((f) => joins(f) || (!only && changed.index.has(f) && !changed.staged.some((s) => s.path === f))));
  const r = await scanSecrets(real, [], undefined, { ...changed, files: onDisk, staged: only ? [] : changed.staged.filter((s) => !joins(s.path)) });
  const old = new Map<string, Promise<Set<string>>>();
  const before = (file: string) => old.get(file) ?? old.set(file, committedText(real, file).then((text) => new Set(limited(text.length, () => findSecrets(text, file)).map((s) => s.mark))).catch(() => new Set<string>())).get(file)!;
  const fresh = await Promise.all(r.secrets.map(async (s) => !(await before(s.file)).has(s.mark)));
  return { secrets: r.secrets.filter((s, i) => fresh[i] && !TEST_FILE.test(s.file)), scanned: r.scanned, gaps: r.gaps };
}

export async function scanSecrets(root: string, nested: string[] = [], change?: Change, exactly?: Changed): Promise<{ secrets: Secret[]; scanned: number; scope: string; gaps: Gap[] }> {
  const [{ files: all, outsideGit, gaps }, changed] = exactly ? [{ files: [...exactly.files], outsideGit: false, gaps: [] as Gap[] }, exactly] : await Promise.all([projectFiles(root, nested), change && changedFiles(root, nested, change)]);
  const files = changed ? all.filter((f) => changed.files.has(f)) : all;
  const scope = changed ? `only files changed since ${changed.since}, staged or not; git history not scanned` : outsideGit ? "all files on disk except installed packages, for folders that are not in git; tracked and untracked files that git does not ignore for the rest" : "tracked and untracked files that git does not ignore; git history not scanned";
  let scanned = 0;
  const secrets = (await mapLimit(files, 16, async (path): Promise<Secret[]> => {
    const max = MAX_FILE;
    const file = rel(root, path);
    try {
      const info = await lstat(path);
      if (!info.isFile()) return [];
      if (info.size > max) {
        // Videos, archives and the like hold no readable text; only a large text file is a real gap.
        const handle = await open(path);
        try {
          const { buffer, bytesRead } = await handle.read(Buffer.alloc(8000), 0, 8000, 0);
          if (!buffer.subarray(0, bytesRead).includes(0)) gaps.push({ file, reason: `text file larger than ${max / 1024 / 1024} MB, skipped` });
        } finally { await handle.close(); }
        return [];
      }
      const buf = await readFile(path);
      const wide = (buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff);
      if (!wide && buf.subarray(0, 8000).includes(0)) return [];
      scanned++;
      return limited(buf.length, () => findSecrets(decode(buf), file));
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code !== "ENOENT") gaps.push({ file, reason: code ? `unreadable (${code})` : (e as Error).message });
      return [];
    }
  })).flat();
  const known = new Set(secrets.map((s) => `${s.file}|${s.mark}`));
  if (changed) await mapLimit(changed.staged, 8, async ({ path, read }) => {
    const file = rel(root, path);
    try {
      const buf = await read();

      if (buf[0] !== 0xff && buf[0] !== 0xfe && buf.subarray(0, 8000).includes(0)) return;
      if (!files.includes(path)) scanned++;
      for (const s of limited(buf.length, () => findSecrets(decode(buf), file))) if (!known.has(`${file}|${s.mark}`)) secrets.push({ ...s, hint: `${s.hint}, in the staged version` });
    } catch (e) { gaps.push({ file, reason: `staged version: ${plain((e as Error).message.split("\n")[0], 150)}` }); }
  });
  return { secrets, scanned, scope, gaps };
}

const TEXT_NAME = /\.(json|ya?ml|toml|ini|env|conf|config|cfg|properties|txt|md|xml|html?|css|[cm]?[jt]sx?|vue|py|php|rb|go|rs|java|kt|cs|sh|ps1|bat|sql|tf|tfvars|pem|key)"? (and|differ)/;
export interface PastSecret extends Secret { commit: string; date: string }

/** Searches every added line in every commit. Reports the oldest commit in which each secret appears. */
export async function scanHistory(root: string, timeoutMs = 90_000): Promise<{ secrets: PastSecret[]; commits: number; gaps: Gap[] }> {
  const gaps: Gap[] = [];
  // A repository's own settings must not be able to hide anything either: gpg output, the first commit, or files marked as "do not show".
  const safe = [...SAFE_GIT, "-c", "log.showSignature=false", "-c", "log.showRoot=true", "-c", "core.attributesFile=/dev/null", "-C", root];
  const env = { ...gitEnv(), GIT_ATTR_SOURCE: EMPTY_TREE };
  const shallow = await run(gitProgram(), [...safe, "rev-parse", "--is-shallow-repository"], { env, timeout: 15_000 }).catch((e) => {
    throw new Error(`git history could not be read: ${String(e.stderr || e.message).trim().split("\n")[0]}`);
  });
  if (shallow.stdout.trim() === "true")
    gaps.push({ file: "git history", reason: "shallow clone, older commits are not on this machine" });

  const child = spawn(gitProgram(), [...safe, "log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--relative", "--full-history", "--diff-merges=first-parent",
    "--src-prefix=a/", "--dst-prefix=b/", "--format=%x00%h %as", "--", "."], { env, stdio: ["ignore", "pipe", "pipe"] });
  const found = new Map<string, PastSecret>();
  let commits = 0, commit = "", date = "", file = "", skip = false, removed = 0, added = 0, start = 0, hidden = 0, block: string[] = [], stderr = "", timedOut = false;
  const flush = () => {
    if (block.length && !skip) for (const s of findSecrets(block.join("\n"), file)) found.set(s.mark, { ...s, file: plain(s.file), line: s.line + start - 1, commit, date });
    block = [];
  };
  const onLine = (line: string) => {
    // Inside a hunk, count lines: file content that looks like a diff header must not be read as one.
    if (removed > 0 && line.startsWith("-")) { removed--; return; }
    if (added > 0 && line.startsWith("+")) { added--; if (!skip) block.push(line.slice(1)); if (!added) flush(); return; }
    if (line.startsWith("\0")) { [commit, date] = line.slice(1).split(" ") as [string, string]; commits++; return; }
    if (line.startsWith("+++ ")) { file = line.replace(/^\+\+\+ (?:b\/)?/, "").replace(/\t$/, ""); skip = file === "/dev/null"; return; }
    if (line.startsWith("Binary files ") && TEXT_NAME.test(line)) { hidden++; return; }
    const hunk = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (hunk) { removed = Number(hunk[1] ?? 1); start = Number(hunk[2]); added = Number(hunk[3] ?? 1); }
  };
  const timer = setTimeout(() => { timedOut = true; child.kill(); }, timeoutMs);
  child.stderr.setEncoding("utf8").on("data", (d) => { stderr = (stderr + d).slice(0, 500); });
  const closed = new Promise<number | null>((ok, fail) => { child.on("error", fail); child.on("close", ok); });
  let rest = "";
  const read = (async () => {
    for await (const chunk of child.stdout.setEncoding("utf8")) {
      const lines = (rest + chunk).split("\n");
      rest = lines.pop()!;
      lines.forEach(onLine);
    }
  })();
  const [code] = await Promise.all([closed, read]).finally(() => clearTimeout(timer));
  if (hidden) gaps.push({ file: "git history", reason: `${hidden} change(s) to text files are stored as binary and were not searched` });
  if (timedOut) gaps.push({ file: "git history", reason: `stopped after ${timeoutMs / 1000} seconds and ${commits} commits; older commits not scanned` });
  else if (code !== 0) throw new Error(`git history could not be read: ${stderr.trim() || `git exited with ${code}`}`);
  return { secrets: [...found.values()].sort((a, b) => b.date.localeCompare(a.date)), commits, gaps };
}
