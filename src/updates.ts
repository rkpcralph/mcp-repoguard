import { tmpdir } from "node:os";
import { cacheGet, cacheSet, getJson } from "./http.ts";
import { findProgram, howTo, start } from "./programs.ts";
import { Untrusted, install, isInstalledCopy, readRelease } from "./selfupdate.ts";
import { RELEASE_BASE, RELEASE_KEY, VERSION } from "./version.ts";
import { compareVersions } from "./versions.ts";

const DAY = 24 * 3_600_000, HOUR = 3_600_000;
/** Per version, because chats that still run an older one look for themselves. */
const KEY = `updates:${VERSION}`;
interface State { at: number; version: string; failed: boolean; notes: string[]; shownAt?: number }

/** The version is shown to the user, so nothing but a version may come out of an answer from the internet. */
const number = (v: unknown): string => {
  const m = /^v?(\d{1,6}(?:\.\d{1,6}){1,3})$/.exec(String(v).trim());
  if (!m) throw new Error("not a version number");
  return m[1]!;
};

async function tool(name: "trivy" | "semgrep"): Promise<string | undefined> {
  const program = process.env[`REPOGUARD_${name.toUpperCase()}`] ?? findProgram(name);
  if (!program) return undefined; // the scans already say that it is missing
  const env = { ...process.env, TRIVY_DISABLE_TELEMETRY: "true", TRIVY_SKIP_VERSION_CHECK: "true", SEMGREP_SEND_METRICS: "off", SEMGREP_ENABLE_VERSION_CHECK: "0" };
  const { stdout } = await start(program, name === "trivy" ? ["version", "--format", "json"] : ["--version"], { timeout: 20_000, cwd: tmpdir(), env });
  const have = number(name === "trivy" ? JSON.parse(stdout).Version : stdout), latest = number((await getJson(`https://formulae.brew.sh/api/formula/${name}.json`)).versions?.stable);
  return compareVersions(latest, have) > 0 ? `${name === "trivy" ? "Trivy" : "Semgrep"} ${latest} is available, this computer has ${have}. To update it: ${howTo("upgrade", name, program)}` : undefined;
}

const off = (name: string) => /^(off|0|false|no)$/i.test(process.env[name] ?? "");
const byHand = (latest: string) => `repoguard ${latest} is available, this computer has ${VERSION}. In the folder it was cloned to, run "git pull" and then "node scripts/install.mjs". Then open a new chat.`;

/** Updates the installed copy by itself. Returns a message only when the user has to do something. */
async function own(): Promise<string | undefined> {
  const url = process.env.REPOGUARD_RELEASE_URL;
  if (url) {
    // Someone who follows their own copy only gets a message: its releases are not signed with our key.
    if (!url.startsWith("https://")) throw new Error("the release address must start with https://");
    const latest = number((await getJson(url)).version);
    return compareVersions(latest, VERSION) > 0 ? byHand(latest) : undefined;
  }
  try {
    const release = await readRelease(RELEASE_BASE, RELEASE_KEY);
    if (compareVersions(release.version, VERSION) <= 0) return undefined;
    if (off("REPOGUARD_AUTO_UPDATE") || !isInstalledCopy()) return byHand(release.version);
    try {
      if (await install(RELEASE_BASE, release, VERSION)) await cacheSet("installed", { from: VERSION, to: release.version });
      return undefined;
    } catch (e) {
      if (e instanceof Untrusted) throw e;
      return `${byHand(release.version)} Updating by itself did not work (${(e as Error).message.split("\n")[0]!.slice(0, 150)}).`;
    }
  } catch (e) {
    if (e instanceof Untrusted) return `An update of repoguard was refused, because ${e.message}. Version ${VERSION} stays in use. Do not install it by hand before the maker has explained this.`;
    throw e;
  }
}

async function check(): Promise<State> {
  const answers = await Promise.allSettled([own(), tool("trivy"), tool("semgrep")]);
  const state: State = { at: Date.now(), version: VERSION, failed: answers.some((a) => a.status === "rejected"), notes: answers.flatMap((a) => (a.status === "fulfilled" && a.value ? [a.value] : [])) };
  const shownAt = (await cacheGet<State>(KEY))?.value.shownAt;
  if (shownAt) state.shownAt = shownAt;
  await cacheSet(KEY, state);
  return state;
}

let busy: Promise<State> | undefined;
/** Looks for updates once a day, and installs a new repoguard; after a failure again an hour later. Called at the start of a scan, so it costs no extra time. */
export async function lookForUpdates(): Promise<State | undefined> {
  if (off("REPOGUARD_UPDATE_CHECK")) return undefined;
  const have = (await cacheGet<State>(KEY))?.value;
  if (have && have.version === VERSION && Date.now() - have.at < (have.failed ? HOUR : DAY)) return have;
  return busy ??= check().finally(() => { busy = undefined; });
}

/** The message for the user, at most once a day. An answer that is not there yet is left for the next result. */
export async function updateMessage(looking: Promise<State | undefined>, patience = 2000): Promise<string> {
  let timer: NodeJS.Timeout | undefined;
  const state = await Promise.race([looking.catch(() => undefined), new Promise<undefined>((r) => { timer = setTimeout(() => r(undefined), patience); })]).finally(() => clearTimeout(timer));
  const done = (await cacheGet<{ from: string; to: string }>("installed"))?.value;
  let news = "";
  if (done?.to === VERSION) { await cacheSet("installed", {}); news = `\n\nNote for the user: repoguard was updated from ${done.from} to ${VERSION}.`; }
  if (!state?.notes.length || (state.shownAt && Date.now() - state.shownAt < DAY)) return news;
  await cacheSet(KEY, { ...state, shownAt: Date.now() });
  return `${news}\n\nNote for the user, updates available:\n${state.notes.map((n) => `  - ${n}`).join("\n")}`;
}
