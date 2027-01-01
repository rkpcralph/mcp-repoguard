import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { NATIVE, conanName } from "./clibs.ts";
import type { PackageRef } from "./intel.ts";
import { withFolder } from "./programs.ts";
import { trivy } from "./trivy.ts";
import { compareVersions } from "./versions.ts";

/**
 * A second opinion. OSV has no advisories from the Ruby advisory database and misses some PHP ones, while Trivy's database has them; the
 * reverse also happens. Trivy gets only a list of names and versions, and compares it with the database it keeps on this machine.
 */
const TYPES: Record<string, string> = {
  npm: "npm", PyPI: "pypi", "crates.io": "cargo", Packagist: "composer", RubyGems: "gem", Go: "golang", NuGet: "nuget", Maven: "maven", Pub: "pub", Hex: "hex", SwiftURL: "swift", CocoaPods: "cocoapods", ConanCenter: "conan", vcpkg: "conan",
};
/** Ecosystems for which OSV alone is known to be incomplete. */
export const NEEDS_SECOND = new Set(["Packagist", "RubyGems", "CocoaPods", "ConanCenter", "vcpkg"]);
/** Ecosystems that OSV has nothing about, so it is not asked. Their names then stay on this machine. */
export const ONLY_SECOND = new Set(["CocoaPods"]);

export function purl(p: PackageRef): string | undefined {
  const type = TYPES[p.ecosystem];
  if (!type) return undefined;
  const name = p.ecosystem === "PyPI" ? p.name.toLowerCase().replace(/[-_.]+/g, "-") : p.ecosystem === "Maven" ? p.name.replace(":", "/") : p.ecosystem === "vcpkg" ? conanName(p.name) : p.name;
  return `pkg:${type}/${name.split("/").map(encodeURIComponent).join("/")}@${encodeURIComponent((p.ecosystem === "Go" ? "v" : "") + p.version.replace(/^v/, ""))}`;
}

async function look(pkgs: PackageRef[]): Promise<any[][] | string> {
  const purls = pkgs.map(purl);
  const components = purls.flatMap((u, i) => (u ? [{ type: "library", name: pkgs[i]!.name, version: pkgs[i]!.version, purl: u, "bom-ref": `p${i}` }] : []));
  const out: any[][] = pkgs.map(() => []);
  if (!components.length) return out;
  return withFolder("list", async (dir) => {
    const file = join(dir, "packages.cdx.json");
    await writeFile(file, JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", version: 1, components }));
    // The memory cache lets several scans run at the same time.
    const report = await trivy(["sbom", "--scanners", "vuln", "--cache-backend", "memory", "--offline-scan", file], 180_000);
    if (typeof report === "string") return report;
    for (const v of (report.Results ?? []).flatMap((r: any) => r.Vulnerabilities ?? [])) {
      const at = /^p(\d+)$/.exec(String(v.PkgIdentifier?.BOMRef))?.[1];
      if (at === undefined || !out[Number(at)]) throw new Error("Trivy gave an unexpected answer");
      // The data for Conan writes the letter of OpenSSL 1.1.1y as 1.1.1-y.
      out[Number(at)]!.push(NATIVE.has(pkgs[Number(at)]!.ecosystem) ? { ...v, FixedVersion: String(v.FixedVersion ?? "").replace(/(\d)-([a-z])(?![\w.])/g, "$1$2") } : v);
    }
    return out;
  });
}

/** Versions named in a fix text such as "~> 5.2.4, >= 5.2.4.3" or "4.17.21, 5.0.0". Some are only the edge of a range, so they are tried first. */
export const namedVersions = (text: string): string[] =>
  [...String(text).matchAll(/(?:^|[,\s|])(<=?|[>=~^]*)\s*v?(\d[\w.+-]*)/g)].filter((m) => !m[1]!.startsWith("<")).map((m) => m[2]!);

/** Trivy's findings, in the shape of OSV records. `known` tells which ids are already covered for a package. A string means it could not run. */
export async function secondOpinion(pkgs: PackageRef[], known: (i: number) => Set<string>): Promise<any[][] | string> {
  const found = await look(pkgs);
  if (typeof found === "string") return found;
  const fresh = found.map((list, i) => { const have = known(i); return list.filter((v) => ![v.VulnerabilityID, ...(v.VendorIDs ?? [])].some((id) => have.has(id))); });
  // Try every version that is named as a fix: only those in which the problem is really gone count.
  const tries = new Map<string, PackageRef>();
  fresh.forEach((list, i) => list.forEach((v) => { for (const version of namedVersions(v.FixedVersion)) if (compareVersions(version, pkgs[i]!.version) > 0) tries.set(`${i}|${version}`, { ...pkgs[i]!, version }); }));
  const keys = [...tries.keys()];
  const after = keys.length ? await look([...tries.values()]) : [];
  if (typeof after === "string") return after;
  const left = new Map(keys.map((k, n) => [k, new Set(after[n]!.map((v) => v.VulnerabilityID))]));
  return fresh.map((list, i) => list.map((v) => ({
    id: v.VulnerabilityID, aliases: v.VendorIDs ?? [], summary: v.Title ?? v.Description, published: v.PublishedDate, references: [v.PrimaryURL, ...(v.References ?? [])].filter(Boolean).map((url) => ({ url })),
    database_specific: { severity: v.Severity }, severity: [...new Set(Object.values<any>(v.CVSS ?? {}).map((c) => c.V3Vector).filter(Boolean))].map((score) => ({ type: "CVSS_V3", score })),
    affected: [{ package: { ecosystem: pkgs[i]!.ecosystem, name: pkgs[i]!.name }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, ...[...new Set(namedVersions(v.FixedVersion))].filter((version) => left.get(`${i}|${version}`)?.has(v.VulnerabilityID) === false).map((fixed) => ({ fixed }))] }] }],
  })));
}
