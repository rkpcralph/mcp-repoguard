import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { type KevEntry, PRIORITIES, type Priority, type Severity, epssScores, kevCatalog, prioritise } from "./intel.ts";
import { findProgram } from "./programs.ts";
import { trivy } from "./trivy.ts";

const run = promisify(execFile);
export interface ImageIssue { id: string; severity: Severity; title: string; fixed?: string; epss?: number; kev?: KevEntry; priority: Priority; reason: string }
export interface ImagePackage { name: string; version: string; kind: "system" | "app"; from: string; /** Found without a location of its own: usually shipped inside another tool, such as pip. */ bundled: boolean; issues: ImageIssue[] }

async function docker(...args: string[]): Promise<string> {
  const program = findProgram("docker");
  if (!program) throw new Error("Docker is not installed");
  try { return (await run(program, args, { timeout: 15_000 })).stdout.trim(); } catch (e) {
    throw new Error(/daemon|connect/i.test(String((e as { stderr?: string }).stderr)) ? "Docker is not running" : `docker ${args[0]} failed`);
  }
}

export async function localImages(): Promise<string[]> {
  return (await docker("image", "ls", "--format", "{{.Repository}}:{{.Tag}}")).split("\n").filter((l) => l && !l.includes("<none>"));
}

/** Only looks at images already on this machine; nothing is pulled. */
export async function scanImageContents(image: string, warnings: string[]): Promise<{ packages: ImagePackage[]; os?: string; eos: boolean; created?: string } | string> {
  if (!/^[A-Za-z0-9][\w./:@-]*$/.test(image)) throw new Error("that is not a valid image name");
  const host = process.env.DOCKER_HOST ?? (await docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").catch(() => ""));
  const report = await trivy(["image", "--scanners", "vuln", "--image-src", "docker,podman", image], 300_000, host ? { DOCKER_HOST: host } : {});
  if (typeof report === "string") return report;
  if (!report.Metadata?.OS?.Family && !(report.Results ?? []).length) return "Trivy recognized no system and no packages in this image, so there was nothing to compare";
  const rows = (report.Results ?? []).flatMap((r: any) => (r.Vulnerabilities ?? []).map((v: any) => ({ v, kind: r.Class === "os-pkgs" ? "system" as const : "app" as const, from: r.Class === "os-pkgs" ? "system packages" : String(r.Target) })));
  const cves = [...new Set<string>(rows.map((r: any) => String(r.v.VulnerabilityID)).filter((i: string) => i.startsWith("CVE-")))];
  const [kev, epss] = cves.length ? await Promise.all([kevCatalog(warnings), epssScores(cves, warnings)]) : [undefined, new Map<string, number>()];
  const packages = new Map<string, ImagePackage>();
  for (const { v, kind, from } of rows) {
    const severity = (["critical", "high", "medium", "low"].find((s) => s === String(v.Severity).toLowerCase()) ?? "unknown") as Severity;
    const base = { severity, malicious: false, epss: epss.get(v.VulnerabilityID), kev: kev?.get(v.VulnerabilityID) };
    const key = `${kind}|${v.PkgName}|${v.InstalledVersion}`;
    if (!packages.has(key)) packages.set(key, { name: v.PkgName, version: v.InstalledVersion, kind, from, bundled: kind === "app" && from === "Python" && !v.PkgPath, issues: [] });
    const p = packages.get(key)!;
    if (p.issues.some((i) => i.id === v.VulnerabilityID)) continue;
    p.issues.push({
      id: v.VulnerabilityID, severity, title: String(v.Title ?? v.Description ?? "").replace(/\s+/g, " ").slice(0, 160), ...(v.FixedVersion ? { fixed: v.FixedVersion } : {}),
      ...(base.epss === undefined ? {} : { epss: base.epss }), ...(base.kev ? { kev: base.kev } : {}), ...prioritise(base),
    });
  }
  const order = (i: ImageIssue) => PRIORITIES.indexOf(i.priority) * 10 - (i.epss ?? 0);
  for (const p of packages.values()) p.issues.sort((a, b) => order(a) - order(b));
  const os = report.Metadata?.OS;
  return {
    packages: [...packages.values()].sort((a, b) => order(a.issues[0]!) - order(b.issues[0]!)), eos: !!os?.EOSL,
    ...(os?.Family ? { os: `${os.Family} ${os.Name ?? ""}`.trim() } : {}), ...(report.Metadata?.ImageConfig?.created ? { created: String(report.Metadata.ImageConfig.created).slice(0, 10) } : {}),
  };
}
