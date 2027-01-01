import { NotFound, cacheGet, cacheSet, getJson, getText, mapLimit } from "./http.ts";
import { isPrivateName } from "./lockfiles.ts";
import { compareVersions } from "./versions.ts";

/** Package managers of C and C++. OSV does not know their names, but it does know many of these libraries by the address of their source code. */
export const NATIVE = new Set(["ConanCenter", "vcpkg"]);

/** Names in Conan and vcpkg, with the address under which OSV answers. Each of these was tried. */
const REPOS: Record<string, string> = Object.fromEntries(`zlib github.com/madler/zlib|openssl github.com/openssl/openssl|libcurl,curl github.com/curl/curl|expat github.com/libexpat/libexpat|libpng github.com/pnggroup/libpng
sqlite3 github.com/sqlite/sqlite|libssh2 github.com/libssh2/libssh2|freetype github.com/freetype/freetype|libarchive github.com/libarchive/libarchive|opencv,opencv3,opencv4 github.com/opencv/opencv|yaml-cpp github.com/jbeder/yaml-cpp
libjpeg-turbo github.com/libjpeg-turbo/libjpeg-turbo|libxml2 gitlab.gnome.org/gnome/libxml2|libtiff,tiff gitlab.com/libtiff/libtiff|ffmpeg git.ffmpeg.org/ffmpeg.git|openjpeg github.com/uclouvain/openjpeg|mbedtls github.com/Mbed-TLS/mbedtls
libgit2 github.com/libgit2/libgit2|nghttp2,libnghttp2 github.com/nghttp2/nghttp2|c-ares github.com/c-ares/c-ares|grpc github.com/grpc/grpc|lz4 github.com/lz4/lz4|hiredis github.com/redis/hiredis|harfbuzz github.com/harfbuzz/harfbuzz|icu github.com/unicode-org/icu
libuv github.com/libuv/libuv|libsndfile github.com/libsndfile/libsndfile|openexr github.com/AcademySoftwareFoundation/openexr|assimp github.com/assimp/assimp|xz_utils,liblzma github.com/tukaani-project/xz|botan github.com/randombit/botan|cryptopp github.com/weidai11/cryptopp
civetweb github.com/civetweb/civetweb|libheif github.com/strukturag/libheif|libde265 github.com/strukturag/libde265|jasper github.com/jasper-software/jasper|libssh gitlab.com/libssh/libssh-mirror|flac,libflac github.com/xiph/flac|vorbis,libvorbis github.com/xiph/vorbis
libzip github.com/nih-at/libzip|lua github.com/lua/lua|cpp-httplib github.com/yhirose/cpp-httplib|drogon github.com/drogonframework/drogon|libwebsockets github.com/warmcat/libwebsockets`.split(/[|\n]/).flatMap((l) => { const [names, repo] = l.split(" "); return names!.split(",").map((n) => [n, `https://${repo}`]); }));
/** Addresses read from the files of vcpkg during this scan. */
const learned = new Map<string, string>();
export const repoOf = (ecosystem: string, name: string): string | undefined => (NATIVE.has(ecosystem) ? REPOS[name.toLowerCase()] ?? learned.get(name) : undefined);
/** The name under which Trivy's database knows a vcpkg package, which is the one in Conan. */
export const conanName = (name: string) => ({ curl: "libcurl", tiff: "libtiff", "nlohmann-json": "nlohmann_json", liblzma: "xz_utils", opencv4: "opencv", nghttp2: "libnghttp2" })[name] ?? name;

const same = (repo: unknown) => String(repo).toLowerCase().replace(/\.git$|\/+$/g, "");
/** OSV describes these by the commits of the source code, with the version numbers next to them. This gives them the shape of other packages. */
export function asNative(record: any, pkg: { ecosystem: string; name: string }): any {
  const repo = repoOf(pkg.ecosystem, pkg.name), events: any[] = [];
  for (const a of record.affected ?? []) {
    const git = (a.ranges ?? []).filter((r: any) => r.type === "GIT" && same(r.repo) === same(repo));
    if (!git.length) continue;
    const said = [...a.ranges.filter((r: any) => r.type !== "GIT").map((r: any) => r.events), ...git.flatMap((r: any) => (r.database_specific?.extracted_events ?? []).map((e: any) => e.range))];
    for (const e of said.flat()) for (const k of ["introduced", "fixed"] as const) { const v = /^(?:[a-z]+[-_])?[vn]?(\d+(?:[._]\d+)*[a-z]?)$/i.exec(String(e?.[k] ?? ""))?.[1]?.replaceAll("_", "."); if (v && (v === "0" || v.includes("."))) events.push({ [k]: v }); }
  }
  return { ...record, affected: [{ package: { ecosystem: pkg.ecosystem, name: pkg.name }, ranges: [{ type: "ECOSYSTEM", events }] }] };
}

export interface VcpkgNeed { name: string; /** The lowest version that is good enough. */ min?: string; features: string[]; defaults: boolean }
export interface VcpkgFile { needs: VcpkgNeed[]; /** Versions the project sets. */ fixed: Map<string, string>; /** The moment in the history of vcpkg that decides the other versions. */ baseline?: string; /** Patterns of packages from a registry of your own. */ own: string[] }

const plainVersion = (v: unknown) => String(v ?? "").replace(/#\d+$/, "");
const needsIn = (list: unknown): VcpkgNeed[] => { if (list !== undefined && !Array.isArray(list)) throw new Error("not a list of packages"); return ((list ?? []) as any[]).flatMap((d: any): VcpkgNeed[] => {
  if (typeof d !== "string" && typeof d?.name !== "string") throw new Error("a package without a name");
  // "host" packages only help to build, such as vcpkg-cmake.
  if (typeof d === "string") return [{ name: d, features: [], defaults: true }];
  return !d.host ? [{ name: d.name, ...(d["version>="] ? { min: plainVersion(d["version>="]) } : {}), features: (d.features ?? []).map((f: any) => String(f?.name ?? f)), defaults: d["default-features"] !== false }] : [];
}); };
export function readVcpkg(text: string, settings?: string): VcpkgFile {
  const m = JSON.parse(text);
  if (!m || typeof m !== "object" || Array.isArray(m)) throw new Error("not a vcpkg.json");
  const s = settings ? JSON.parse(settings) : m["vcpkg-configuration"] ?? m.configuration ?? {}, main = s["default-registry"];
  const public_ = !main || main.kind === "builtin" || /^https:\/\/github\.com\/microsoft\/vcpkg(\.git)?\/?$/i.test(String(main.repository ?? "")), baseline = String(main?.baseline ?? m["builtin-baseline"] ?? "");
  return {
    needs: [...needsIn(m.dependencies), ...Object.values<any>(m.features ?? {}).flatMap((f) => needsIn(f?.dependencies))].filter((d) => d.name !== m.name),
    fixed: new Map((m.overrides ?? []).map((o: any) => [String(o.name), plainVersion(o.version ?? o["version-semver"] ?? o["version-string"] ?? o["version-date"])])),
    ...(public_ && /^[0-9a-f]{40}$/.test(baseline) ? { baseline } : {}),
    own: [...(s.registries ?? []).flatMap((r: any) => (r.packages ?? []).map(String)), ...(public_ ? [] : ["*"])],
  };
}
const fits = (pattern: string, name: string) => (pattern.endsWith("*") ? name.startsWith(pattern.slice(0, -1)) : pattern === name);
export const isOwn = (v: VcpkgFile, name: string) => isPrivateName(name) || v.own.some((p) => fits(p, name));

const RAW = "https://raw.githubusercontent.com/microsoft/vcpkg";
interface Port { needs: VcpkgNeed[]; defaults: string[]; features: Record<string, VcpkgNeed[]>; repo?: string }
async function portOf(baseline: string, name: string): Promise<Port> {
  const key = `vcpkg:${baseline}:${name}`, hit = await cacheGet<Port>(key);
  if (hit) return hit.value;
  const [m, build] = await Promise.all([getJson(`${RAW}/${baseline}/ports/${name}/vcpkg.json`), getText(`${RAW}/${baseline}/ports/${name}/portfile.cmake`).catch((e) => { if (e instanceof NotFound) return ""; throw e; })]);
  const repo = /\bvcpkg_from_github\s*\([^)]{0,3000}?\bREPO\s+"?([\w.-]+\/[\w.-]+)/.exec(build.slice(0, 200_000))?.[1];
  const port: Port = { needs: needsIn(m.dependencies), defaults: (m["default-features"] ?? []).map((f: any) => String(f?.name ?? f)), features: Object.fromEntries(Object.entries<any>(m.features ?? {}).map(([k, f]) => [k, needsIn(f?.dependencies)])), ...(repo ? { repo: `https://github.com/${repo}` } : {}) };
  await cacheSet(key, port);
  return port;
}
async function versionsAt(baseline: string): Promise<Record<string, string>> {
  const key = `vcpkg:${baseline}`, hit = await cacheGet<Record<string, string>>(key);
  if (hit) return hit.value;
  const d = (await getJson(`${RAW}/${baseline}/versions/baseline.json`)).default ?? {}, out = Object.fromEntries(Object.entries<any>(d).map(([n, v]) => [n, String(v.baseline)]));
  await cacheSet(key, out);
  return out;
}
/** Every package vcpkg would install for this file, in the versions that its baseline and the file itself set. */
export async function vcpkgAlong(v: VcpkgFile): Promise<{ list: { name: string; version: string; via: string[] }[]; missed: string[]; reason?: string }> {
  const missed = new Set<string>(), baseline = v.baseline!, versions = await versionsAt(baseline), nodes = new Map<string, { via: string[]; min?: string; done: Set<string> }>();
  let reason: string | undefined, layer = v.needs.map((n) => ({ n, via: [] as string[] }));
  for (let round = 0; layer.length && round < 40 && nodes.size < 1000; round++) {
    const next = await mapLimit(layer, 8, async ({ n, via }) => {
      const node = nodes.get(n.name) ?? { via, done: new Set<string>() };
      nodes.set(n.name, node);
      if (n.min && (!node.min || compareVersions(n.min, node.min) > 0)) node.min = n.min;
      if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(n.name) || isOwn(v, n.name) || !versions[n.name]) { missed.add(n.name); return []; }
      let port: Port;
      try { port = await portOf(baseline, n.name); } catch (e) { missed.add(n.name); if (!(e instanceof NotFound)) reason ??= (e as Error).message; return []; }
      if (port.repo) learned.set(n.name, port.repo);
      const parts = ["", ...(n.defaults ? port.defaults : []), ...n.features.flatMap((f) => (f === "*" ? Object.keys(port.features) : f))].filter((f) => !node.done.has(f));
      for (const f of parts) node.done.add(f);
      return parts.flatMap((f) => (f ? port.features[f] ?? [] : port.needs)).map((x) => ({ n: x, via: x.name === n.name ? node.via : [...node.via, n.name] }));
    });
    layer = next.flat();
  }
  const list = [...nodes].filter(([name]) => !isOwn(v, name)).flatMap(([name, node]) => {
    const base = versions[name], version = v.fixed.get(name) ?? (node.min && (!base || compareVersions(node.min, base) > 0) ? node.min : base);
    return version ? [{ name, version, via: node.via }] : [];
  });
  return { list, missed: [...missed], ...(reason ? { reason } : {}) };
}
