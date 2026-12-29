import { getJson, mapLimit } from "./http.ts";
import { type Dep, isPrivateName, pyName } from "./lockfiles.ts";
import { POPULAR } from "./popular.ts";

const lists = new Map<string, { names: Map<string, string>; joined: Map<string, string> }>();
const same = (ecosystem: string, name: string) => (ecosystem === "PyPI" ? pyName(name) : name.toLowerCase());
const joined = (name: string) => name.replace(/[-_.]/g, "");
/** Signs that look alike in most typefaces. */
const drawn = (name: string) => name.replaceAll("0", "o").replaceAll("1", "l").replaceAll("rn", "m").replaceAll("vv", "w");
function listOf(ecosystem: string) {
  if (!Object.hasOwn(POPULAR, ecosystem)) return undefined;
  if (!lists.has(ecosystem)) {
    const names = new Map(POPULAR[ecosystem]!.split(" ").map((n) => [same(ecosystem, n), n]));
    lists.set(ecosystem, { names, joined: new Map([...names].map(([k, n]) => [joined(k), n])) });
  }
  return lists.get(ecosystem)!;
}

const LETTERS = "abcdefghijklmnopqrstuvwxyz0123456789-_./@";
/** Every spelling that is one slip away: a letter missing, extra, wrong, or two swapped. */
function* slips(name: string): Generator<string> {
  for (let i = 0; i <= name.length; i++) {
    const before = name.slice(0, i), after = name.slice(i);
    if (after) yield before + after.slice(1);
    if (after.length > 1) yield before + after[1] + after[0] + after.slice(2);
    for (const c of LETTERS) { yield before + c + after; if (after) yield before + c + after.slice(1); }
  }
}

/** The well-known package this name can be mistaken for. undefined = none, or the name is well known itself. Nothing is sent anywhere. */
export function lookalike(ecosystem: string, name: string): string | undefined {
  const list = listOf(ecosystem), own = same(ecosystem, name);
  if (!list || own.length < 4 || own.length > 100 || list.names.has(own)) return undefined;
  const near = list.joined.get(joined(own)) ?? list.names.get(drawn(own));
  if (near) return near;
  const parts = own.split("-");
  if (parts.length === 2 && list.names.has(`${parts[1]}-${parts[0]}`)) return list.names.get(`${parts[1]}-${parts[0]}`);
  // Short names are close to each other by chance. At five letters only two swapped ones count.
  if (own.length === 5) for (let i = 0; i < 4; i++) { const hit = list.names.get(own.slice(0, i) + own[i + 1] + own[i] + own.slice(i + 2)); if (hit) return hit; }
  if (own.length < 6) return undefined;
  // Another number at the end is normally another edition, such as boto and boto3.
  const letters = own.replace(/\d+/g, "");
  for (const s of slips(own)) { const hit = list.names.get(s); if (hit !== undefined && s.replace(/\d+/g, "") !== letters) return hit; }
  return undefined;
}

/** A package that many people use is not a trap, however much it looks like another one. Only npm tells how often a package is used. */
async function widelyUsed(ecosystem: string, name: string): Promise<boolean> {
  if (ecosystem !== "npm") return false;
  try { return ((await getJson(`https://api.npmjs.org/downloads/point/last-week/${name}`)).downloads ?? 0) >= 50_000; } catch { return false; }
}

export interface NameDoubt { dep: Pick<Dep, "ecosystem" | "name">; like: string }
export async function doubtfulNames(deps: Pick<Dep, "ecosystem" | "name">[]): Promise<NameDoubt[]> {
  const found = deps.flatMap((dep) => { const like = isPrivateName(dep.name) ? undefined : lookalike(dep.ecosystem, dep.name); return like ? [{ dep, like }] : []; });
  const used = await mapLimit(found, 4, (d) => widelyUsed(d.dep.ecosystem, d.dep.name));
  return found.filter((_, i) => !used[i]);
}
