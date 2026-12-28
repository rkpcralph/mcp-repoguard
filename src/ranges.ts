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

export function satisfies(ecosystem: string, version: string, spec: string): boolean | undefined {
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
