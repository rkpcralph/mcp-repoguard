import { PRIORITIES, type Priority } from "./intel.ts";
import type { Gap } from "./lockfiles.ts";
import { plain } from "./safe.ts";

export const LABEL: Record<Priority, string> = { now: "FIX NOW", soon: "FIX SOON", planned: "PLAN", review: "REVIEW", routine: "ROUTINE" };
const DOT: Record<Priority, string> = { now: "🔴", soon: "🔴", planned: "🟠", review: "🟡", routine: "⚪" };

/** One thing to do, whichever check it came from. */
export interface Todo { priority: Priority; what: string; why: string; fix: string; safe: string; command?: string; /** Package this is about, to recognise it in another check. */ about?: string }
/** One finding with its place, for programs that read the result. */
export interface Place { rule: string; id: string; file: string; line?: number; message: string; priority: Priority }
/** The outcome of one check: `text` is the full result, its first line the status. */
export interface Outcome { text: string; todos: Todo[]; accepted: string[]; gaps: Gap[]; places?: Place[]; /** What changed since the last scan. */ since?: string; notes?: string[]; /** Things the reader must know to judge the result, such as a source that did not answer. */ warnings?: string[] }

export const clip = (s: unknown, n: number) => { const t = plain(s, 5000).replace(/\s+/g, " ").trim(); return t.length > n ? `${t.slice(0, n)}…` : t; };

/** Makes text from outside safe inside a table: no extra columns, links, images or HTML. */
export const cell = (s: unknown, n = 160) => clip(s, n).replace(/[\\|<>[\]`*]/g, (c) => `\\${c}`);

export function table(head: string[], rows: string[][]): string[] {
  return [`| ${head.join(" | ")} |`, `|${head.map(() => " --- ").join("|")}|`, ...rows.map((r) => `| ${r.join(" | ")} |`)];
}

export const urgency = (p: Priority) => `${DOT[p]} ${LABEL[p]}`;
export const sortTodos = (t: Todo[]) => [...t].sort((a, b) => PRIORITIES.indexOf(a.priority) - PRIORITIES.indexOf(b.priority));

export function todoTable(todos: Todo[], limit: number): string[] {
  const shown = todos.slice(0, limit);
  const commands = shown.flatMap((t, i) => (t.command ? [`  ${i + 1}. ${plain(t.command, 600)}`] : []));
  return [
    ...table(["#", "Urgency", "What", "Why", "Fix", "Breaks something else?"], shown.map((t, i) => [String(i + 1), urgency(t.priority), t.what, t.why, t.fix, t.safe])),
    ...(todos.length > shown.length ? ["", `${todos.length - shown.length} less urgent item(s) not shown.`] : []),
    ...(commands.length ? ["", "Commands, same numbers:", ...commands] : []),
  ];
}

export function gapLines(gaps: Gap[], max = 15): string[] {
  const byFile = Map.groupBy(gaps, (g) => g.file);
  const lines = [...byFile].map(([file, g]) => `  - ${plain(file, 200)}: ${g.slice(0, 3).map((x) => plain(x.reason)).join("; ")}${g.length > 3 ? `; and ${g.length - 3} more` : ""}`);
  return lines.length > max ? [...lines.slice(0, max), `  - and ${lines.length - max} more files`] : lines;
}
