import { readdir } from "node:fs/promises";
import { basename, dirname, join, relative } from "node:path";
import type { Priority } from "./intel.ts";
import { type Gap, walk } from "./lockfiles.ts";
import { readProjectFile } from "./safe.ts";

/** Matches * ? and [abc] within one name, step by step: a regular expression could take minutes on a pattern made for that. */
function fits(pattern: string, name: string): boolean {
  const parts = pattern.slice(0, 500).match(/\*+|\[[^\]]{1,100}\]|\\?[^]/g) ?? [];
  let at = new Set([0]);
  for (const p of parts) {
    const next = new Set<number>();
    for (const i of at) {
      if (p.startsWith("*")) { for (let j = i; j <= name.length; j++) next.add(j); break; }
      const c = name[i];
      if (c === undefined) continue;
      if (p.length > 2 && p.startsWith("[")) { const set = p.slice(1, -1), not = set.startsWith("^"); if (inSet(set.slice(not ? 1 : 0), c) !== not) next.add(i + 1); }
      else if (p === "?" || p.at(-1) === c) next.add(i + 1);
    }
    if (!(at = new Set([...next].sort((a, b) => a - b))).size) return false;
  }
  return at.has(name.length);
}
function inSet(set: string, c: string): boolean {
  for (let i = 0; i < set.length; i++) {
    if (set[i + 1] === "-" && set[i + 2] !== undefined) { if (c >= set[i]! && c <= set[i + 2]!) return true; i += 2; } else if (set[i] === c) return true;
  }
  return false;
}

/** Docker's rules: the last matching line wins, `!` brings a path back, and a matched folder covers its contents. */
export function dockerIgnores(rules: string, name: string): boolean {
  let ignored = false;
  for (const raw of rules.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const keep = line.startsWith("!");
    // The name is directly in the build folder, so "**/" in front changes nothing and "/**" behind covers all its contents.
    const pattern = line.replace(/^!/, "").trim().replace(/^(?:\.?\/)+/, "").replace(/\/+$/, "").replace(/^(?:\*\*\/)+/, "").replace(/(?<=[^/])(?:\/\*\*)+$/, keep ? "$&" : "");
    if (!pattern.includes("/") && fits(pattern, name)) ignored = !keep;
  }
  return ignored;
}

const SENSITIVE: { test: RegExp; priority: Priority; why: string }[] = [
  { test: /^\.env(\..+)?$|^\.envrc$/, priority: "soon", why: "usually holds passwords and keys" },
  { test: /^(id_(rsa|ed25519|ecdsa)|.+\.(pem|key|p12|pfx))$/, priority: "soon", why: "may be a private key" },
  { test: /^\.git$/, priority: "planned", why: "holds the full history, including anything that was ever deleted" },
];
const TEMPLATE = /example|sample|template|dist$/i;

export interface Copied { dockerfile: string; name: string; priority: Priority; why: string; ignoreFile: string }

/** Finds sensitive files next to a Dockerfile that `COPY .` takes into the image. */
export async function copiedIntoImage(root: string): Promise<{ found: Copied[]; dockerfiles: number; gaps: Gap[] }> {
  const dockerfiles: string[] = [];
  const gaps = await walk(root, (path, name) => { if (/^(.*\.)?(Dockerfile|Containerfile)(\..+)?$/.test(name)) dockerfiles.push(path); });
  const found: Copied[] = [];
  for (const path of dockerfiles.sort()) {
    let text: string;
    try { text = (await readProjectFile(path)).replace(/\\\r?\n/g, " "); } catch (e) { gaps.push({ file: relative(root, path), reason: `could not be read (${(e as Error).message})` }); continue; }
    const copiesAll = [...text.matchAll(/^[ \t]*(?:COPY|ADD)[ \t]+(\S.*)$/gim)].some((m) => !/--from=/.test(m[1]!) && m[1]!.replace(/--\S+\s+/g, "").replace(/[[\]",]/g, " ").trim().split(/\s+/).slice(0, -1).some((s) => /^(\.\/?|\/|\*)$/.test(s)));
    if (!copiesAll) continue;
    const dir = dirname(path);
    const own = `${basename(path)}.dockerignore`;
    const names = await readdir(dir);
    const ignoreFile = names.includes(own) ? own : ".dockerignore";
    const rules = names.includes(ignoreFile) ? await readProjectFile(join(dir, ignoreFile)).catch((e: Error) => { gaps.push({ file: relative(root, join(dir, ignoreFile)), reason: `could not be read (${e.message}), so nothing counts as ignored` }); return ""; }) : "";
    for (const name of names.sort()) {
      const s = SENSITIVE.find((x) => x.test.test(name));
      if (s && !TEMPLATE.test(name) && !dockerIgnores(rules, name)) found.push({ dockerfile: relative(root, path), name, priority: s.priority, why: s.why, ignoreFile: relative(root, join(dir, ignoreFile)) });
    }
  }
  return { found, dockerfiles: dockerfiles.length, gaps };
}
