// Refreshes src/popular.ts: the most used package names, to recognize names that look almost the same. Run it now and then: node scripts/popular.mjs
import { writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
const get = async (url) => { const r = await fetch(url, { headers: { "user-agent": "repoguard-mcp" }, signal: AbortSignal.timeout(60_000) }); if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`); return r; };
const json = async (url) => (await get(url)).json();
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const pages = async (count, one, pause = 0) => { const out = []; for (let i = 1; i <= count; i++) { out.push(...(await one(i))); if (pause) await wait(pause); } return out; };

const sources = {
  // The names of all npm packages with a million downloads a week, collected by the npm-high-impact package.
  async npm() {
    const { dist } = await json("https://registry.npmjs.org/npm-high-impact/latest");
    const tar = gunzipSync(Buffer.from(await (await get(dist.tarball)).arrayBuffer()));
    for (let at = 0; at + 512 <= tar.length;) {
      const name = tar.subarray(at, at + 100).toString().replace(/\0.*$/s, ""), size = parseInt(tar.subarray(at + 124, at + 136).toString(), 8) || 0;
      if (name === "package/lib/top-download.js") return [...tar.subarray(at + 512, at + 512 + size).toString().matchAll(/^\s+'([^']+)'/gm)].map((m) => m[1]).slice(0, 8000);
      at += 512 + Math.ceil(size / 512) * 512;
    }
    throw new Error("npm-high-impact has another layout now");
  },
  PyPI: async () => (await json("https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json")).rows.map((r) => r.project).slice(0, 8000),
  // crates.io asks for at most one request a second.
  "crates.io": () => pages(20, async (p) => (await json(`https://crates.io/api/v1/crates?sort=downloads&per_page=100&page=${p}`)).crates.map((c) => c.name), 1000),
  Packagist: () => pages(15, async (p) => (await json(`https://packagist.org/explore/popular.json?per_page=100&page=${p}`)).packages.map((c) => c.name)),
  NuGet: () => pages(2, async (p) => (await json(`https://azuresearch-usnc.nuget.org/query?q=&take=1000&skip=${(p - 1) * 1000}&sortBy=totalDownloads-desc`)).data.map((c) => c.id)),
  RubyGems: () => pages(50, async (p) => (await json(`https://rubygems.org/api/v1/search.json?query=${encodeURIComponent("downloads:>20000000")}&page=${p}`)).map((g) => g.name), 150),
};
const least = { npm: 5000, PyPI: 5000, "crates.io": 1500, Packagist: 1000, NuGet: 1500, RubyGems: 700 };
const lists = Object.fromEntries(await Promise.all(Object.entries(sources).map(async ([eco, read]) => {
  const names = [...new Set((await read()).filter((n) => /^[@\w./-]{1,150}$/.test(n)))];
  if (names.length < least[eco]) throw new Error(`${eco}: only ${names.length} names, so nothing was changed`);
  console.log(`${eco}: ${names.length}`);
  return [eco, names.sort().join(" ")];
})));
writeFileSync(new URL("../src/popular.ts", import.meta.url), `// Made by scripts/popular.mjs on ${new Date().toISOString().slice(0, 10)}. Names from npm-high-impact, top-pypi-packages, crates.io, Packagist, NuGet and RubyGems.\nexport const POPULAR: Record<string, string> = ${JSON.stringify(lists, null, 2)};\n`);
