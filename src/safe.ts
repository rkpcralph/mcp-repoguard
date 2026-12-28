import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { dirname, relative, sep } from "node:path";
import { createContext, Script } from "node:vm";

/**
 * The scanned project is not trusted: it may come from a stranger. Everything that reads its files or shows its text goes through here.
 */

/** Characters that can start a new line or reverse text, and so make project text look like repoguard's own output. */
const CONTROL = /[\p{Cc}\u2028\u2029\u202a-\u202e\u2066-\u2069]/u;
export const hasControl = (s: string) => CONTROL.test(s);
/** One line, without login details in web addresses. */
export const plain = (s: unknown, max = 400): string => {
  const t = String(s ?? "").replace(/[\p{Cc}\u2028\u2029\u202a-\u202e\u2066-\u2069]+/gu, " ").replace(/\/\/[^\s/@]{1,500}@/g, "//");
  return t.length > max ? `${t.slice(0, max)}…` : t;
};

/** A path inside the project, written the same on every system: results, accepted risks and patterns all use "/". */
export const rel = (root: string, path: string) => relative(root, path).split(sep).join("/");

export const isInside = (root: string, path: string) => path === root || path.startsWith(root.endsWith(sep) ? root : root + sep);

/** Reads a normal file of at most `max` bytes. A link is refused, because it can point anywhere on this computer. */
export async function readProjectFile(path: string, max = 2 * 1024 * 1024): Promise<string> {
  // Windows cannot refuse a link while opening, so look first.
  if (constants.O_NOFOLLOW === undefined && (await lstat(path)).isSymbolicLink()) throw new Error("is a link, not followed");
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)).catch((e: NodeJS.ErrnoException) => { throw e.code === "ELOOP" ? new Error("is a link, not followed") : e; });
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new Error("is not a normal file");
    if (info.size > max) throw new Error(`is larger than ${Math.round(max / 1024 / 1024)} MB`);
    return decode(await handle.readFile());
  } finally { await handle.close(); }
}

/** Windows tools often save text as UTF-16, which starts with a marker. */
export function decode(buf: Buffer): string {
  if (buf[0] === 0xff && buf[1] === 0xfe) return buf.subarray(2).toString("utf16le");
  if (buf[0] === 0xfe && buf[1] === 0xff) return Buffer.from(buf.subarray(2, buf.length - (buf.length % 2))).swap16().toString("utf16le");
  return buf.toString("utf8").replace(/^\ufeff/, "");
}

/** Keeps the paths that really lie inside the folder, also after following links in the folders above them. */
export async function onlyInside(root: string, paths: string[]): Promise<{ inside: string[]; outside: string[] }> {
  const base = await realpath(root), folders = new Map<string, Promise<boolean>>();
  const inside: string[] = [], outside: string[] = [];
  for (const path of paths) {
    const dir = dirname(path);
    if (!folders.has(dir)) folders.set(dir, realpath(dir).then((d) => isInside(base, d), (e) => e.code === "ENOENT"));
    if (!isInside(root, path) || hasControl(relative(root, path)) || !(await folders.get(dir)!)) { outside.push(path); continue; }
    inside.push(path);
  }
  return { inside, outside };
}

/** "inside", "outside" or "broken": where a link leads. */
export async function linkTarget(root: string, path: string): Promise<{ state: "inside" | "outside" | "broken"; path?: string; file?: boolean }> {
  try {
    const target = await realpath(path);
    return { state: isInside(await realpath(root), target) ? "inside" : "outside", path: target, file: (await lstat(target)).isFile() };
  } catch { return { state: "broken" }; }
}

/** The texts between two markers. Unlike a regular expression, this stays fast on a file made to be slow. */
export function between(text: string, open: string, close: string): string[] {
  const out: string[] = [];
  for (let at = 0; ;) {
    const from = text.indexOf(open, at);
    if (from < 0) return out;
    const to = text.indexOf(close, from + open.length);
    if (to < 0) return out;
    out.push(text.slice(from + open.length, to));
    at = to + close.length;
  }
}
/** The text without everything between two markers. */
export function without(text: string, open: string, close: string): string {
  let out = "", at = 0;
  for (;;) {
    const from = text.indexOf(open, at);
    const to = from < 0 ? -1 : text.indexOf(close, from + open.length);
    if (to < 0) return out + text.slice(at);
    out += text.slice(at, from);
    at = to + close.length;
  }
}

const box = createContext({ job: undefined as unknown });
const call = new Script("job()");
let late = 0, lateAt = 0;
/**
 * Runs work that cannot pause by itself, and stops it when it takes too long. A file made to be slow would otherwise freeze the whole server.
 * After a few of those the limit drops, so a project full of them cannot keep it busy either.
 */
export function limited<T>(size: number, work: () => T): T {
  if (Date.now() - lateAt > 600_000) late = 0;
  let out: T | undefined;
  box.job = () => { out = work(); };
  try {
    call.runInContext(box, { timeout: late < 4 ? 5000 + Math.min(Math.round(size / 200), 60_000) : 500 });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ERR_SCRIPT_EXECUTION_TIMEOUT") throw e;
    late++; lateAt = Date.now();
    throw new Error("is too slow to read, so reading was stopped");
  } finally { box.job = undefined; }
  return out as T;
}
