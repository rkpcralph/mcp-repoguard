import { createHash } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

const MAX_BYTES = 60 * 1024 * 1024;
const cacheDir = () => process.env.REPOGUARD_CACHE_DIR ?? join(homedir(), ".cache", "repoguard");

/** How long to wait for one answer. Shorter when someone is waiting for it: a connection that hangs is then tried again sooner. */
export const patience = { ms: 20_000 };

export class NotFound extends Error {}

/** Fetch JSON. A 404 throws NotFound; every other failure throws too. Nothing is ever turned into "no results". */
export const getJson = async (url: string, body?: unknown): Promise<any> => JSON.parse(await request(url, body, (res) => res.text()));
export const getText = (url: string): Promise<string> => request(url, undefined, (res) => res.text());
export const getBytes = (url: string): Promise<Buffer> => request(url, undefined, async (res) => Buffer.from(await res.arrayBuffer()));

async function request<T extends { length: number }>(url: string, body: unknown, read: (res: Response) => Promise<T>): Promise<T> {
  let last: unknown;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt) await new Promise((r) => setTimeout(r, 400 * 2 ** attempt));
    let res: Response;
    try {
      res = await fetch(url, {
        method: body === undefined ? "GET" : "POST",
        headers: { accept: "application/json", "user-agent": "repoguard-mcp", ...(body === undefined ? {} : { "content-type": "application/json" }) },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(patience.ms),
      });
    } catch (e) {
      last = new Error(`${new URL(url).host}: ${(e as Error).message}`);
      continue;
    }
    if (res.status === 404) throw new NotFound(`${new URL(url).host}: not found`);
    if (res.status === 429 || res.status >= 500) {
      last = new Error(`${new URL(url).host}: HTTP ${res.status}`);
      continue;
    }
    if (!res.ok) throw new Error(`${new URL(url).host}: HTTP ${res.status}`);
    const text = await read(res);
    if (text.length > MAX_BYTES) throw new Error(`${new URL(url).host}: response too large`);
    return text;
  }
  throw last;
}

export interface Cached<T> { value: T; ageMs: number }

const file = (key: string) => join(cacheDir(), createHash("sha256").update(key).digest("hex") + ".json");

export async function cacheGet<T>(key: string): Promise<Cached<T> | undefined> {
  try {
    const { at, value } = JSON.parse(await readFile(file(key), "utf8"));
    return { value, ageMs: Date.now() - at };
  } catch {
    return undefined;
  }
}

export async function cacheSet(key: string, value: unknown): Promise<void> {
  try {
    await mkdir(cacheDir(), { recursive: true });
    const tmp = `${file(key)}.${process.pid}.${Math.random().toString(36).slice(2)}`;
    // Only for this user: it can say where a project has a mistake.
    await writeFile(tmp, JSON.stringify({ at: Date.now(), value }), { mode: 0o600 });
    await rename(tmp, file(key));
  } catch {
    // The cache is an optimisation: an unwritable disk must not break a scan.
  }
}

export async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await fn(items[i]!);
      }
    }),
  );
  return out;
}
