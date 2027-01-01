import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { AcceptedRisks } from "./accepted.ts";
import { type Brought, brings, newestFor } from "./brings.ts";
import { type Build, type Commit, type Wanted, planOf } from "./commands.ts";
import { cacheGet, cacheSet, mapLimit } from "./http.ts";
import { type RegistryInfo, checkPackages, registryInfo } from "./intel.ts";
import { isOn } from "./interactive.ts";
import { type Gap, isPrivateName, pyName } from "./lockfiles.ts";
import { doubtfulNames, lookalike } from "./names.ts";
import { newlyWritten } from "./newdeps.ts";
import { plain } from "./safe.ts";
import { scanCommit } from "./secrets.ts";
import { compareVersions } from "./versions.ts";

/** What one check says. "stop" cannot be right, "ask" is for the user to decide, "note" is only for Claude, "unknown" could not be checked. */
interface Verdict { level: "ok" | "note" | "ask" | "stop" | "unknown"; text: string }

const MANIFEST: Record<string, string[]> = { npm: ["package.json"], PyPI: ["pyproject.toml", "requirements.txt", "Pipfile"], Packagist: ["composer.json"], "crates.io": ["Cargo.toml"], RubyGems: ["Gemfile"], NuGet: [] };
const text = (path: string) => readFile(path, "utf8").catch(() => "");
/** A package the project already uses was a choice of the user, so it is not questioned again. */
async function alreadyUsed(p: Wanted): Promise<boolean> {
  if (p.written) return false;
  const name = p.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  for (const f of MANIFEST[p.ecosystem] ?? []) if (new RegExp(String.raw`(^|["'\s])${name}(?![\w./-])`, "im").test(await text(join(p.dir, f)))) return true;
  return false;
}
/** npm can be told to get some names from a company's own registry. Those names are nobody else's business. */
async function ownRegistry(p: Wanted): Promise<boolean> {
  if (isPrivateName(p.name)) return true;
  if (p.ecosystem === "Go") {
    // "go env -w" keeps its settings in a file.
    const kept = (await Promise.all([join(homedir(), "Library", "Application Support", "go", "env"), join(homedir(), ".config", "go", "env"), join(process.env.APPDATA ?? homedir(), "go", "env")].map(text))).join("\n");
    const set = (k: string) => process.env[k] ?? new RegExp(String.raw`^${k}=(.*)$`, "m").exec(kept)?.[1]?.trim() ?? "", proxy = set("GOPROXY");
    return (!!proxy && !/^(https:\/\/proxy\.golang\.org|direct)/.test(proxy)) || `${set("GOPRIVATE")},${set("GONOPROXY")}`.split(",").map((s) => s.trim().replace(/\/?\*$/, "")).some((s) => s && (s.startsWith("*.") ? p.name.split("/")[0]!.endsWith(s.slice(1)) : p.name === s || p.name.startsWith(`${s}/`)));
  }
  if (p.ecosystem === "PyPI") return !!(process.env.PIP_INDEX_URL || process.env.PIP_EXTRA_INDEX_URL || process.env.UV_INDEX_URL);
  if (p.ecosystem !== "npm") return false;
  const scope = p.name.startsWith("@") ? p.name.split("/")[0]!.toLowerCase() : undefined;
  const lines = (await Promise.all([text(join(p.dir, ".npmrc")), text(join(homedir(), ".npmrc"))])).join("\n").split("\n");
  return lines.some((l) => { const m = /^\s*(?:(@[^:\s]+):)?registry\s*=\s*(\S+)/.exec(l); return !!m && !/^["']?https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\b/.test(m[2]!) && (!m[1] || m[1].toLowerCase() === scope); });
}
/** npx runs what the project has installed, and only otherwise downloads something. */
const isLocal = (p: Wanted) => { if (!p.runs || p.ecosystem !== "npm") return false; for (let d = p.dir; ; d = dirname(d)) { if (existsSync(join(d, "node_modules", ".bin", p.name)) || existsSync(join(d, "node_modules", p.name))) return true; if (d === dirname(d)) return false; } };

/** Go names a folder inside a module, such as golang.org/x/tools/cmd/stringer. The longest part that exists is the module. */
async function goModule(p: Wanted): Promise<{ name: string; info: RegistryInfo } | undefined> {
  const parts = p.name.split("/").slice(0, 10), names = parts.map((_, i) => parts.slice(0, i + 1).join("/")).slice(1).reverse();
  const all = await Promise.all(names.map((n) => registryInfo("Go", n, p.version))), i = all.findIndex(Boolean);
  return i < 0 ? undefined : { name: names[i]!, info: all[i]! };
}

async function judge(p: Wanted): Promise<Verdict | undefined> {
  if (isLocal(p) || (await ownRegistry(p))) return undefined;
  const label = plain(`${p.name}${p.version ? ` ${p.version}` : ""}`, 120);
  if (p.spec) { const version = await newestFor(p.ecosystem, p.name, p.spec).catch(() => undefined); if (version) p = { ...p, version }; }
  const module = p.ecosystem === "Go" ? await goModule(p) : undefined;
  if (module) p = { ...p, name: module.name };
  const info = module?.info ?? (p.ecosystem === "Go" ? undefined : await registryInfo(p.ecosystem, p.name, p.version)), like = lookalike(p.ecosystem, p.name);
  // Companies keep their own Java and Go packages next to the public ones, and the command itself stops when a name does not exist.
  if (!info && (p.ecosystem === "Go" || p.ecosystem === "Maven")) return { level: "unknown", text: `${label}: it is not in the public list, so it is private, very new or misspelled${like ? `. Did you mean ${like}?` : ""}` };
  if (!info) return { level: "stop", text: `${label} does not exist on ${p.ecosystem}, so the name is misspelled or invented${like ? `. Did you mean ${like}?` : ""}` };
  if (p.version && !info.version && (p.ecosystem === "npm" || p.ecosystem === "PyPI")) return { level: "stop", text: `${plain(p.name, 100)} has no version ${plain(p.version, 40)}; the latest is ${plain(info.latest, 40)}` };
  const version = info.version ?? p.version ?? info.latest, warnings: string[] = [], gaps: Gap[] = [];
  const self = { ecosystem: p.ecosystem, name: p.ecosystem === "PyPI" ? pyName(p.name) : p.name, version };
  let along: Brought | undefined, missed = "";
  try { along = await inTime(brings(self), 5000); } catch (e) { missed = plain((e as Error).message, 150); }
  const [results, doubts, used] = await Promise.all([checkPackages([self, ...(along?.list ?? [])], warnings, gaps), doubtfulNames([p]), alreadyUsed(p)]);
  const isSelf = (x: { name: string; version: string }) => x.name === self.name && x.version === self.version;
  const r = [...results.values()].find(isSelf), bad = r?.findings.find((f) => f.malicious), full = `${plain(p.name, 100)} ${plain(version, 40)}`;
  if (bad) return { level: "stop", text: `${full} is known malware (${bad.id})` };
  const others = [...results.values()].filter((x) => !isSelf(x)), worst = (x: (typeof others)[number]) => `${plain(x.name, 100)} ${plain(x.version, 40)}`;
  const trap = others.find((x) => x.findings.some((f) => f.malicious));
  if (trap) return { level: "stop", text: `${full} brings along ${worst(trap)}, which is known malware (${trap.findings.find((f) => f.malicious)!.id})` };
  const asks: string[] = [], age = info.firstPublished ? Math.floor((Date.now() - Date.parse(info.firstPublished)) / 86_400_000) : Infinity;
  if (doubts.length) asks.push(`the name looks like the well-known package ${like}`);
  if (age < 30) asks.push(`the package is only ${age} day(s) old`);
  const serious = r?.findings.filter((f) => f.priority === "now" || f.priority === "soon") ?? [];
  // Only a version that solves all of them helps.
  const fixes = serious.map((f) => f.fixed), fixed = fixes.every((v) => v !== undefined) ? fixes.sort(compareVersions).at(-1) : undefined;
  if (serious.length) asks.push(`it has ${serious.length} serious known vulnerabilit${serious.length === 1 ? "y" : "ies"} (${serious.slice(0, 3).map((f) => f.cves[0] ?? f.id).join(", ")})${fixed ? `; fixed in ${plain(fixed, 40)}` : ""}`);
  // Attackers use these right now. Other serious ones are only mentioned: the one who installs can seldom change them.
  const attacked = others.filter((x) => x.findings.some((f) => f.priority === "now")), risky = others.filter((x) => !attacked.includes(x) && x.findings.some((f) => f.priority === "soon"));
  const which = (l: typeof others) => `${l.slice(0, 3).map((x) => { const f = x.findings.find((f) => f.priority === "now" || f.priority === "soon")!; return `${worst(x)} (${f.cves[0] ?? f.id})`; }).join(", ")}${l.length > 3 ? ` and ${l.length - 3} more` : ""}`;
  if (attacked.length) asks.push(`it brings along ${which(attacked)}, with a vulnerability that attackers use now`);
  if (asks.length && !used) return { level: "ask", text: `${full}: ${asks.join("; ")}` };
  // Without Trivy only one database is asked. That is enough for most packages; a gap says for which it is not.
  if (gaps.length && !r) return { level: "unknown", text: `${full} completely: ${plain(gaps[0]!.reason, 300)}` };
  if (missed) return { level: "unknown", text: `the packages that ${full} brings along (${missed}); the package itself ${serious.length || r ? "has known issues" : "is fine"}` };
  const notes = [...asks, ...(risky.length ? [`brings along ${which(risky)} with serious known vulnerabilities`] : []), ...warnings.filter((w) => !/^The second/.test(w)).slice(0, 1).map((w) => plain(w, 200)), ...(r && !serious.length ? [`${r.findings.length} known issue(s), none urgent`] : []), ...info.notes.filter((n) => !/^runs a script/.test(n)).map((n) => plain(n, 200))];
  const count = along?.list.length ?? 0, whole = `${full}${count ? ` and ${along!.partly ? `${count} of the packages` : `${count} package${count === 1 ? "" : "s"}`} it brings along` : ""}`;
  return { level: notes.length ? "note" : "ok", text: notes.length ? `${full}: ${notes.join("; ")}` : whole };
}

const DAY = 24 * 3600_000, MOST = 30;
/** New packages in the project's own files. A build runs many times a day, so what was fine is mentioned once. */
async function written(b: Build, silent: boolean, safe: (what: string, work: () => Promise<Verdict | undefined>) => Promise<Verdict | undefined>): Promise<(Verdict | undefined)[]> {
  const { root, packages } = await newlyWritten(b.dir, b.tool), key = `written:${root}`, told = (await cacheGet<Record<string, number>>(key))?.value ?? {}, now = Date.now();
  const id = (p: Wanted) => `${p.ecosystem}|${p.name}|${p.version ?? p.spec ?? ""}`, open = [...new Map(packages.map((p) => [id(p), p])).values()].filter((p) => !(now - (told[id(p)] ?? 0) < DAY));
  if (!open.length) return [];
  const list = open.slice(0, MOST), verdicts = await mapLimit(list, 8, (p) => safe(plain(p.name, 100), () => judge(p)));
  const done = list.filter((_, i) => { const l = verdicts[i]?.level; return l !== "stop" && !(l === "ask" && silent); });
  await cacheSet(key, { ...Object.fromEntries(Object.entries(told).filter(([, t]) => now - t < DAY)), ...Object.fromEntries(done.map((p) => [id(p), now])) });
  return [...verdicts, ...(open.length > MOST ? [{ level: "unknown" as const, text: `${open.length - MOST} more new packages in the project files; use scan_dependencies` }] : [])];
}

async function secretsIn(c: Commit): Promise<Verdict | undefined> {
  let root = c.dir;
  while (!existsSync(join(root, ".git"))) { if (root === dirname(root)) return undefined; root = dirname(root); }
  const [r, accepted] = await Promise.all([scanCommit(root, c), AcceptedRisks.load(root)]);
  const found = r.secrets.filter((s) => !accepted.covers([`secret-${s.mark.slice(0, 8)}`], s.file, s.file));
  if (found.length) return { level: "ask", text: `this commit holds ${found.length} possible password(s) or key(s): ${found.slice(0, 5).map((s) => `${s.rule} in ${plain(s.file, 200)}:${s.line} (id secret-${s.mark.slice(0, 8)})`).join(", ")}${found.length > 5 ? " and more" : ""}` };
  if (r.gaps.length) return { level: "unknown", text: `passwords in ${plain(r.gaps[0]!.file, 200)}: ${plain(r.gaps[0]!.reason, 150)}${r.gaps.length > 1 ? `, and ${r.gaps.length - 1} more` : ""}` };
  return r.scanned ? { level: "ok", text: `no passwords or keys in ${r.scanned} changed file(s)` } : undefined;
}

const inTime = <T>(work: Promise<T>, ms: number) => new Promise<T>((done, fail) => { const t = setTimeout(() => fail(new Error("it took too long")), ms); work.then(done, fail).finally(() => clearTimeout(t)); });

/** Called by Claude Code before every command. Returns what to print: nothing when there was nothing to check. */
export async function hook(input: string, ms = 12_000): Promise<string> {
  const call = JSON.parse(input), command = call?.tool_input?.command;
  if (call?.hook_event_name !== "PreToolUse" || typeof command !== "string" || typeof call.cwd !== "string") return "";
  const plan = planOf(command, call.cwd);
  if ((!plan.packages.length && !plan.commits.length && !plan.builds.length) || !(await isOn(call.cwd))) return "";
  // Where nobody gets to see a question, not doing it is the safe answer. In auto mode Claude Code can answer it by itself.
  const silent = ["auto", "bypassPermissions", "dontAsk"].includes(call.permission_mode);
  const safe = async (what: string, work: () => Promise<Verdict | undefined>): Promise<Verdict | undefined> => { try { return await inTime(work(), ms); } catch (e) { return { level: "unknown", text: `${what}: ${plain((e as Error).message, 200)}` }; } };
  const unique = [...new Map(plan.packages.map((p) => [`${p.ecosystem}|${p.name}|${p.version}`, p])).values()];
  const builds = [...new Map(plan.builds.map((b) => [`${b.tool}|${b.dir}`, b])).values()].slice(0, 5);
  const fromFiles = mapLimit(builds, 2, (b) => inTime(written(b, silent, safe), ms * 1.5).catch((e): Verdict[] => (/inside a git repository/.test((e as Error).message) ? [] : [{ level: "unknown", text: `new packages in the project files: ${plain((e as Error).message, 200)}` }]))).then((l) => l.flat());
  const verdicts = (await Promise.all([fromFiles, mapLimit(unique, 8, (p) => safe(plain(p.name, 100), () => judge(p))), mapLimit(plan.commits, 2, (c) => safe("passwords in this commit", () => secretsIn(c)))])).flat().filter((v) => v !== undefined);
  if (!verdicts.length) return "";
  const of = (...l: Verdict["level"][]) => verdicts.filter((v) => l.includes(v.level)).map((v) => v.text);
  const stop = of("stop"), ask = of("ask"), unknown = of("unknown"), note = of("note");
  if (stop.length || ask.length) {
    const refuse = stop.length > 0 || silent;
    const why = `repoguard: ${[...stop, ...ask].join(". ")}.${unknown.length ? ` Not checked: ${unknown.join(". ")}.` : ""}`;
    const next = refuse ? " Do not work around this check. Tell the user what was stopped, and use another package or remove the value if that is clearly right." : "";
    return JSON.stringify({ systemMessage: `${stop.length ? "🔴" : "🟠"} ${why}`, hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: refuse ? "deny" : "ask", permissionDecisionReason: why + next } });
  }
  const good = [...of("ok"), ...note];
  // No decision here: the normal permission rules still apply.
  return JSON.stringify({
    systemMessage: unknown.length ? `🟡 repoguard could not check ${unknown.join(". ")}${good.length ? `. OK: ${good.join(", ")}` : ""}` : note.length ? `🟡 repoguard: ${note.join(". ")}${of("ok").length ? `. OK: ${of("ok").join(", ")}` : ""}` : `🟢 repoguard OK: ${good.join(", ")}`,
    ...(note.length || unknown.length ? { hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: `repoguard: ${[...note, ...unknown.map((u) => `not checked: ${u}`)].join(". ")}` } } : {}),
  });
}
