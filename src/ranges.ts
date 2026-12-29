import semver from "semver";
import { compareVersions } from "./versions.ts";

const release = (v: string) => (/^\d+(\.\d+)*/.exec(v.trim().replace(/^v/i, ""))?.[0] ?? "").split(".").map(Number);

/** PEP 440 specifiers such as ">=1.2,<2" or "~=1.4". undefined = cannot be judged. */
export function pepSatisfies(version: string, spec: string): boolean | undefined {
  for (const part of spec.split(",").map((s) => s.trim()).filter(Boolean)) {
    const m = /^(===|==|!=|<=|>=|~=|<|>)\s*v?(\d[\w.+!-]*?)(\.\*)?$/.exec(part);
    if (!m) return undefined;
    const [, op, want, star] = m as unknown as [string, string, string, string | undefined];
    const prefix = (w: number[]) => { const have = release(version); return w.every((n, i) => (have[i] ?? 0) === n); };
    const c = compareVersions(version, want);
    const ok = op === "==" || op === "===" ? (star ? prefix(release(want)) : c === 0)
      : op === "!=" ? !(star ? prefix(release(want)) : c === 0)
      : op === "~=" ? c >= 0 && prefix(release(want).slice(0, -1))
      : op === ">=" ? c >= 0 : op === "<=" ? c <= 0 : op === ">" ? c > 0 : c < 0;
    if (!ok) return false;
  }
  return true;
}

/** Composer constraints. They look like npm's, but "~1.2" also allows 1.9. undefined = cannot be judged, such as a branch name. */
export function composerSatisfies(version: string, spec: string): boolean | undefined {
  const below = (bound: number[]) => { const have = release(version); for (let i = 0; i < Math.max(have.length, bound.length); i++) if ((have[i] ?? 0) !== (bound[i] ?? 0)) return (have[i] ?? 0) < (bound[i] ?? 0); return false; };
  const next = (nums: number[], at: number) => [...nums.slice(0, at), (nums[at] ?? 0) + 1];
  const one = (part: string): boolean | undefined => {
    if (/^[*x]$/i.test(part)) return true;
    const m = /^(\^|~|>=|<=|!=|<>|==?|>|<)?v?(\d+(?:\.\d+)*)((?:\.[*x])+)?([-.]?(?:alpha|beta|a|b|rc|patch|pl|p|dev|stable)[.-]?\d*)?$/i.exec(part);
    if (!m) return undefined;
    const [, op = "", num, star, tail = ""] = m, want = num! + tail, nums = release(num!), c = compareVersions(version, want);
    if (star) return op === "" || op.startsWith("=") ? !below(nums) && below(next(nums, nums.length - 1)) : op === "!=" || op === "<>" ? below(nums) || !below(next(nums, nums.length - 1)) : undefined;
    if (op === "^") { const first = nums.findIndex((n) => n > 0); return c >= 0 && below(next(nums, first < 0 ? nums.length - 1 : first)); }
    if (op === "~") return c >= 0 && below(next(nums, Math.max(0, nums.length - 2)));
    return op === ">=" ? c >= 0 : op === ">" ? c > 0 : op === "<=" ? c <= 0 : op === "<" ? (tail ? c < 0 : below(nums)) : op === "!=" || op === "<>" ? c !== 0 : c === 0;
  };
  const options = spec.split(/\s*\|\|?\s*/).map((option): boolean | undefined => {
    const text = option.trim().replace(/@\w+/g, "").replace(/\s+as\s+\S+$/, "");
    const range = /^v?(\d+(?:\.\d+)*)\s+-\s+v?(\d+(?:\.\d+)*)$/.exec(text);
    if (range) { const to = release(range[2]!); return compareVersions(version, range[1]!) >= 0 && (to.length < 3 ? below(next(to, to.length - 1)) : compareVersions(version, range[2]!) <= 0); }
    const parts = text.replace(/([<>=!^~])\s+/g, "$1").split(/[\s,]+/).filter(Boolean).map(one);
    return !parts.length ? undefined : parts.includes(false) ? false : parts.includes(undefined) ? undefined : true;
  });
  return options.includes(true) ? true : options.includes(undefined) ? undefined : false;
}

/** RubyGems requirements such as "~> 1.4, >= 1.4.2". */
export function gemSatisfies(version: string, spec: string): boolean | undefined {
  let unclear = false;
  for (const part of spec.split(",").map((s) => s.trim()).filter(Boolean)) {
    const m = /^(~>|>=|<=|!=|=|>|<)?\s*(\d[\w.-]*)$/.exec(part);
    if (!m) { unclear = true; continue; }
    const op = m[1] ?? "=", want = m[2]!, c = compareVersions(version, want), have = release(version), nums = release(want);
    const ok = op === "~>" ? c >= 0 && nums.slice(0, Math.max(1, nums.length - 1)).every((n, i) => (have[i] ?? 0) === n)
      : op === ">=" ? c >= 0 : op === "<=" ? c <= 0 : op === ">" ? c > 0 : op === "<" ? c < 0 : op === "!=" ? c !== 0 : c === 0;
    if (!ok) return false;
  }
  return unclear ? undefined : true;
}

/** Cargo requirements: "1.2" means "^1.2", and a comma means "and". */
export function cargoSatisfies(version: string, spec: string): boolean | undefined {
  const range = spec.split(",").map((s) => s.trim()).filter(Boolean).map((s) => (/^\d+(\.\d+){0,2}([-+][\w.+-]+)?$/.test(s) ? `^${s}` : s.replace(/^([<>=~^]+)\s+/, "$1"))).join(" ");
  return semver.valid(version) && range && semver.validRange(range) !== null ? semver.satisfies(version, range, { includePrerelease: true }) : undefined;
}

export function satisfies(ecosystem: string, version: string, spec: string): boolean | undefined {
  if (ecosystem === "RubyGems") return gemSatisfies(version, spec);
  if (ecosystem === "crates.io") return cargoSatisfies(version, spec);
  if (ecosystem === "Packagist") return composerSatisfies(version, spec);
  if (ecosystem === "PyPI") return pepSatisfies(version, spec);
  return semver.valid(version) && semver.validRange(spec) !== null ? semver.satisfies(version, spec, { includePrerelease: true }) : undefined;
}

/** Whether a Python environment marker applies here. undefined = depends on something not known. */
export function markerApplies(marker: string | undefined, python: string | undefined): boolean | undefined {
  if (!marker?.trim()) return true;
  if (/\bextra\s*[=!]=/.test(marker)) return false;
  if (/[()]/.test(marker)) return undefined;
  const clause = (c: string): boolean | undefined => {
    const m = /^\s*(python_version|python_full_version)\s*(<=|>=|==|!=|<|>|~=)\s*["']([^"']+)["']\s*$/.exec(c);
    if (!m || !python) return undefined;
    return pepSatisfies(m[1] === "python_version" ? python.split(".").slice(0, 2).join(".") : python, m[2]! + m[3]!);
  };
  const all = marker.split(/\s+or\s+/).map((o) => {
    const parts = o.split(/\s+and\s+/).map(clause);
    return parts.includes(false) ? false : parts.includes(undefined) ? undefined : true;
  });
  return all.includes(true) ? true : all.includes(undefined) ? undefined : false;
}
