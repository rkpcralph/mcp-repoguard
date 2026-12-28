import { lstat, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { plain, readProjectFile } from "./safe.ts";

export const ACCEPT_FILE = ".repoguard.json";
const MAX_DAYS = 366;
export interface Accepted { id: string; where?: string; reason: string; until: string }

function problem(a: any, now = Date.now()): string | undefined {
  if (typeof a?.id !== "string" || !a.id) return "has no id";
  if (a.where !== undefined && typeof a.where !== "string") return "has an unclear place";
  if (typeof a.reason !== "string" || a.reason.trim().length < 5) return "has no reason";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(a.until ?? "") || Number.isNaN(Date.parse(a.until))) return "has no valid end date";
  const days = (Date.parse(a.until) - now) / 86_400_000;
  if (days < -1) return `ended on ${a.until}, so it counts again`;
  if (days > MAX_DAYS) return "ends more than a year from now";
  return undefined;
}

/** Decisions to live with a finding. Anything incomplete or past its end date is ignored, and said so. */
export class AcceptedRisks {
  private rules: Accepted[] = [];
  warnings: string[] = [];
  used: string[] = [];

  static async load(root: string): Promise<AcceptedRisks> {
    const out = new AcceptedRisks();
    let text: string;
    try { text = await readProjectFile(join(root, ACCEPT_FILE)); } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") out.warnings.push(`${ACCEPT_FILE} could not be read, so nothing is accepted`);
      return out;
    }
    try {
      const list = JSON.parse(text).accepted;
      if (!Array.isArray(list)) throw new Error("no list");
      for (const a of list) {
        const p = problem(a);
        if (p) out.warnings.push(`Accepted risk ${typeof a?.id === "string" ? plain(a.id, 100) : "(unnamed)"} ${p}`);
        else out.rules.push(a);
      }
    } catch { out.warnings.push(`${ACCEPT_FILE} is not valid, so nothing is accepted`); }
    return out;
  }

  /** True when one of these ids is accepted for this place. */
  covers(ids: string[], where: string, label: string): boolean {
    const rule = this.rules.find((r) => ids.includes(r.id) && (!r.where || r.where.toLowerCase() === where.toLowerCase()));
    if (rule) this.used.push(`${plain(label, 200)}: ${plain(rule.reason, 160)} (until ${rule.until})`);
    return !!rule;
  }
}

export async function addAccepted(root: string, a: Accepted): Promise<string> {
  const p = problem(a);
  if (p) throw new Error(`the accepted risk ${p}`);
  const path = join(root, ACCEPT_FILE);
  const info = await lstat(path).catch(() => undefined);
  if (info && !info.isFile()) throw new Error(`${path} is not a normal file`);
  const doc = info ? JSON.parse(await readFile(path, "utf8")) : {};
  if (doc === null || typeof doc !== "object" || (doc.accepted !== undefined && !Array.isArray(doc.accepted))) throw new Error(`${path} has an unexpected layout`);
  doc.accepted = [...(doc.accepted ?? []).filter((x: any) => !(x?.id === a.id && x?.where === a.where)), a];
  await writeFile(path, `${JSON.stringify(doc, null, 2)}\n`);
  return path;
}
