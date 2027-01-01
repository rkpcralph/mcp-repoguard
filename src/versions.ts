/** Good-enough ordering for semver, PEP 440 and similar schemes. Only used to pick a fix version, which is then re-checked against OSV. */
const PRE: Record<string, number> = { dev: -5, a: -4, alpha: -4, b: -3, beta: -3, c: -2, rc: -2, pre: -2, preview: -2 };

const STABLE = new Set(["post", "final", "patch", "release", "ga", "sp", "jre", "android"]);

function tokens(v: string): { nums: number[]; suffix: (number | string)[] } {
  const clean = v.trim().replace(/^v/i, "").replace(/\+.*$/, "");
  const m = /^(\d+(?:\.\d+)*)(.*)$/.exec(clean);
  if (!m) return { nums: [], suffix: [clean] };
  const nums = m[1]!.split(".").map(Number);
  // 1.1.1l and 9e, as OpenSSL and libjpeg do it, come after 1.1.1 and 9. In Python 1.0b is a trial version.
  const letter = /^(z*)([a-z])$/i.exec(m[2]!);
  if (letter && (nums.length !== 2 || !/[abc]/i.test(letter[2]!))) { while (nums.length < 3) nums.push(0); return { nums: [...nums, letter[1]!.length * 26 + letter[2]!.toLowerCase().charCodeAt(0) - 96], suffix: [] }; }
  while (nums.length > 1 && nums.at(-1) === 0) nums.pop();
  const suffix = (m[2]!.toLowerCase().match(/\d+|[a-z]+/g) ?? []).map((t) => (/^\d/.test(t) ? Number(t) : t));
  return { nums, suffix };
}

export function isPrerelease(v: string): boolean {
  const s = tokens(v).suffix;
  return s.length > 0 && !STABLE.has(String(s[0]));
}

export function compareVersions(a: string, b: string): number {
  const x = tokens(a), y = tokens(b);
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d) return Math.sign(d);
  }
  const rank = (s: (number | string)[], pre: boolean) => (s.length === 0 ? 0 : pre ? -1 : 1);
  const r = rank(x.suffix, isPrerelease(a)) - rank(y.suffix, isPrerelease(b));
  if (r) return Math.sign(r);
  for (let i = 0; i < Math.max(x.suffix.length, y.suffix.length); i++) {
    const p = x.suffix[i], q = y.suffix[i];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    if (p === q) continue;
    if (typeof p === "number" && typeof q === "number") return Math.sign(p - q);
    if (typeof p === "number") return -1;
    if (typeof q === "number") return 1;
    const d = (PRE[p] ?? 0) - (PRE[q] ?? 0);
    return d ? Math.sign(d) : p < q ? -1 : 1;
  }
  return 0;
}
