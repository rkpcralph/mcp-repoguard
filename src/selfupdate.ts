import { createHash, createPublicKey, verify } from "node:crypto";
import { copyFile, readFile, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { getBytes, getJson } from "./http.ts";
import { start } from "./programs.ts";
import { compareVersions } from "./versions.ts";

/** Only the copy that scripts/install.mjs made replaces itself. A copy in a git folder belongs to its developer. */
export const INSTALLED = join(homedir(), ".local", "share", "repoguard", "server.mjs");
export const isInstalledCopy = () => fileURLToPath(import.meta.url) === INSTALLED;

export class Untrusted extends Error {}
/** Exactly this text is signed, so a signature cannot be reused for another version or another file. */
export const signedText = (version: string, sha256: string) => Buffer.from(`repoguard release\n${version}\n${sha256}\n`);
const hash = (data: Buffer) => createHash("sha256").update(data).digest("hex");

export interface Release { version: string; sha256: string; signature: string }
/** Reads the newest release. The version is only believed when the signature fits. */
export async function readRelease(base: string, key: string): Promise<Release> {
  const r = await getJson(`${base}/main/release.json`);
  if (!/^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(r?.version) || !/^[0-9a-f]{64}$/.test(r?.sha256) || typeof r.signature !== "string") throw new Error("the release information is not valid");
  const publicKey = createPublicKey({ key: Buffer.from(key, "base64"), format: "der", type: "spki" });
  if (!verify(null, signedText(r.version, r.sha256), publicKey, Buffer.from(r.signature, "base64"))) throw new Untrusted("the signature does not fit");
  return { version: r.version, sha256: r.sha256, signature: r.signature };
}

/** Replaces the installed copy. The old one stays in use until the new one is verified and has proved that it starts. */
export async function install(base: string, r: Release, current: string, target = INSTALLED): Promise<boolean> {
  if (compareVersions(r.version, current) <= 0) return false;
  const old = await readFile(target);
  if (hash(old) === r.sha256) return false; // another chat was first
  const data = await getBytes(`${base}/v${r.version}/dist/server.mjs`);
  if (hash(data) !== r.sha256) throw new Untrusted("the downloaded file is not the signed one");
  const fresh = target.replace(/\.mjs$/, `.new-${process.pid}.mjs`);
  try {
    await writeFile(fresh, data, { mode: 0o755 });
    const { stdout } = await start(fresh, ["--version"], { timeout: 30_000 });
    if (stdout.trim() !== r.version) throw new Error("the new version does not start properly");
    await copyFile(target, target.replace(/\.mjs$/, ".previous.mjs"));
    for (let attempt = 1; ; attempt++) {
      // On Windows a file cannot be replaced while a virus scanner or another chat is reading it.
      try { await rename(fresh, target); break; } catch (e) { if (attempt === 5) throw e; await new Promise((r) => setTimeout(r, 200 * attempt)); }
    }
    return true;
  } finally { await rm(fresh, { force: true }); }
}
