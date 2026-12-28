// Collects the licenses of the packages that end up inside dist/server.mjs. Runs as part of the build.
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
const root = new URL("../", import.meta.url), meta = new URL("dist/meta.json", root);
const inputs = Object.values(JSON.parse(readFileSync(meta, "utf8")).outputs).flatMap((o) => Object.entries(o.inputs).filter(([, i]) => i.bytesInOutput > 0).map(([path]) => path));
const folders = [...new Set(inputs.flatMap((p) => /^(.*node_modules\/(?:@[^/]+\/)?[^/]+)\//.exec(p)?.[1] ?? []))].sort();
const parts = folders.map((f) => {
  const dir = new URL(`${f}/`, root), { name, version, license } = JSON.parse(readFileSync(new URL("package.json", dir), "utf8"));
  const file = readdirSync(dir).sort().find((n) => /^(licen[cs]e|copying)/i.test(n));
  if (!file) console.warn(`${name}: no license file, only "${license}"`);
  return `## ${name} ${version} (${license})\n\n${file ? readFileSync(new URL(file, dir), "utf8").replace(/\r\n/g, "\n").trim() : "This package has no license file."}\n`;
});
writeFileSync(new URL("THIRD-PARTY-NOTICES.md", root), `# Third-party notices\n\ndist/server.mjs contains these packages.\n\n${parts.join("\n")}`);
rmSync(meta);
