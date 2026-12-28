import { createHash } from "node:crypto";
import { stat } from "node:fs/promises";
import { mapLimit } from "./http.ts";
import { rel } from "./safe.ts";
import { type Gap, walk } from "./lockfiles.ts";
import { withLocalCopy } from "./stage.ts";
import { trivy } from "./trivy.ts";

const CONFIG_FILE = /(Dockerfile|Containerfile)|\.(tf|tofu|tfvars|hcl|ya?ml|json|tpl)$/;
const NOT_CONFIG = /^(package(-lock)?|composer|tsconfig.*|.*\.lock)\.json$|^pnpm-lock\.yaml$/;

export interface Misconfig { id: string; /** Names this one place by its text, like the ids of code findings. */ mark: string; title: string; severity: string; file: string; line?: number; message: string; fix: string }

/** Checks Terraform, Dockerfiles, Kubernetes and similar files. Returns a string when it cannot run. */
export async function scanConfigFiles(root: string): Promise<{ issues: Misconfig[]; files: number; gaps: Gap[] } | string> {
  const files: string[] = [];
  const gaps = await walk(root, (path, name) => { if (CONFIG_FILE.test(name) && !NOT_CONFIG.test(name)) files.push(path); });
  const small = (await mapLimit(files, 16, async (path) => {
    if ((await stat(path)).size <= 2 * 1024 * 1024) return [path];
    // Large JSON files are data; no tool accepts configuration that big.
    if (!path.endsWith(".json")) gaps.push({ file: rel(root, path), reason: "larger than 2 MB, skipped" });
    return [];
  })).flat();
  const report = await withLocalCopy(root, small, (copy) => trivy(["config", copy], 180_000),
    // Comments in the project must not switch checks off unseen; accept_risk is the visible way to do that.
    (text) => text.replace(/\b(trivy|tfsec):(ignore|skip)/gi, "$1-$2"));
  if (typeof report === "string") return report;
  const results: any[] = report.Results ?? [];
  const times = new Map<string, number>();
  const target = (r: any) => String(r.Target).replaceAll("\\", "/");
  const markOf = (r: any, m: any): string => {
    const cause = m.CauseMetadata ?? {}, code = (cause.Code?.Lines ?? []).filter((l: any) => l.IsCause).map((l: any) => String(l.Content).trim()).join(" ");
    const id = `${m.ID ?? m.AVDID}-${createHash("sha256").update([target(r), cause.Resource ?? "", code || m.Message || ""].join("\0")).digest("hex").slice(0, 8)}`, n = (times.get(id) ?? 0) + 1;
    times.set(id, n);
    return n > 1 ? `${id}-${n}` : id;
  };
  const issues = results.flatMap((r) => (r.Misconfigurations ?? []).filter((m: any) => m.Status !== "PASS").map((m: any): Misconfig => ({
    id: m.ID ?? m.AVDID, mark: markOf(r, m), title: m.Title ?? "", severity: String(m.Severity ?? "UNKNOWN").toLowerCase(), file: target(r), message: m.Message ?? "", fix: m.Resolution ?? "",
    ...(m.CauseMetadata?.StartLine ? { line: m.CauseMetadata.StartLine } : {}),
  })));
  for (const file of report.unreadable) gaps.push({ file, reason: "Trivy could not read all of it, so mistakes in it can be missed" });
  const rank = ["critical", "high", "medium", "low"];
  const pos = (s: string) => (rank.includes(s) ? rank.indexOf(s) : rank.length);
  return { issues: issues.sort((a, b) => pos(a.severity) - pos(b.severity)), files: results.filter((r) => r.Class === "config" && r.Target !== ".").length, gaps };
}
