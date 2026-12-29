import { createHash } from "node:crypto";
import { realpath, stat } from "node:fs/promises";
import { cacheGet, cacheSet } from "./http.ts";

/** The online rules get better over time, so nothing is reused for longer than this. */
const DAY = 24 * 3600_000;
export const digest = (...parts: string[]) => createHash("sha256").update(JSON.stringify(parts)).digest("hex");

/** What Semgrep said about one file. No code is kept, only where something was found and which rule found it. */
export interface Answer { results: any[]; errors: any[] }
interface Entry extends Answer { hash: string; at: number }
interface Book { key: string; files: Record<string, Entry> }

const META = ["category", "subcategory", "confidence", "likelihood", "impact", "vulnerability_class"];
export const short = (r: any) => ({ check_id: r.check_id, path: r.path, start: r.start, end: r.end, extra: { message: r.extra?.message, severity: r.extra?.severity, metadata: Object.fromEntries(META.filter((k) => k in (r.extra?.metadata ?? {})).map((k) => [k, r.extra.metadata[k]])) } });

/** Changes whenever another version of the program is installed. */
export async function programStamp(program: string): Promise<string> {
  try { const path = await realpath(program), s = await stat(path); return `${path}:${s.size}:${s.mtimeMs}`; } catch { return program; }
}

/** Earlier answers for files that did not change, as long as the program and the rules did not either. */
export async function recall(name: string, key: string, hashes: Map<string, string>): Promise<Map<string, Answer>> {
  const book = (await cacheGet<Book>(name))?.value, out = new Map<string, Answer>();
  if (book?.key !== key || !book.files) return out;
  for (const [file, hash] of hashes) {
    const e = Object.hasOwn(book.files, file) ? book.files[file] : undefined, age = e ? Date.now() - e.at : -1;
    if (e && e.hash === hash && age >= 0 && age < DAY && Array.isArray(e.results) && Array.isArray(e.errors)) out.set(file, e);
  }
  return out;
}

export async function remember(name: string, key: string, fresh: Map<string, Answer & { hash: string }>): Promise<void> {
  if (!fresh.size) return;
  const book = (await cacheGet<Book>(name))?.value, now = Date.now();
  const kept = book?.key === key && book.files ? Object.entries(book.files).filter(([, e]) => now - e.at < DAY) : [];
  await cacheSet(name, { key, files: Object.fromEntries([...kept, ...[...fresh].map(([file, a]): [string, Entry] => [file, { hash: a.hash, at: now, results: a.results.map(short), errors: a.errors }])]) } satisfies Book);
}
