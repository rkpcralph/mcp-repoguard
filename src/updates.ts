import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import { promisify } from "node:util";
import { cacheGet, cacheSet, getJson } from "./http.ts";
import { findProgram } from "./trivy.ts";
import { RELEASE_URL, VERSION } from "./version.ts";
import { compareVersions } from "./versions.ts";

const run = promisify(execFile);
const DAY = 24 * 3_600_000, HOUR = 3_600_000;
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
  const { stdout } = await run(program, name === "trivy" ? ["version", "--format", "json"] : ["--version"], { timeout: 20_000, cwd: tmpdir(), env });
  const have = number(name === "trivy" ? JSON.parse(stdout).Version : stdout), latest = number((await getJson(`https://formulae.brew.sh/api/formula/${name}.json`)).versions?.stable);
  return compareVersions(latest, have) > 0 ? `${name === "trivy" ? "Trivy" : "Semgrep"} ${latest} is available, this computer has ${have}. ${/\/(homebrew|Cellar|linuxbrew)\//i.test(program) ? `Update it with: brew upgrade ${name}` : "Update it the way it was installed."}` : undefined;
}

async function own(): Promise<string | undefined> {
  const url = process.env.REPOGUARD_RELEASE_URL ?? RELEASE_URL;
  if (!url) return undefined;
  if (!url.startsWith("https://")) throw new Error("the release address must start with https://");
  const latest = number((await getJson(url)).version);
  return compareVersions(latest, VERSION) > 0 ? `repoguard ${latest} is available, this computer has ${VERSION}. In the folder it was cloned to, run: git pull && node scripts/install.mjs. Then open a new chat.` : undefined;
}

async function check(): Promise<State> {
  const answers = await Promise.allSettled([own(), tool("trivy"), tool("semgrep")]);
  const state: State = { at: Date.now(), version: VERSION, failed: answers.some((a) => a.status === "rejected"), notes: answers.flatMap((a) => (a.status === "fulfilled" && a.value ? [a.value] : [])) };
  const shownAt = (await cacheGet<State>("updates"))?.value.shownAt;
  if (shownAt) state.shownAt = shownAt;
  await cacheSet("updates", state);
  return state;
}

let busy: Promise<State> | undefined;
/** Looks for updates once a day; after a failure again an hour later. Called at the start of a scan, so it costs no extra time. */
export async function lookForUpdates(): Promise<State | undefined> {
  if (/^(off|0|false|no)$/i.test(process.env.REPOGUARD_UPDATE_CHECK ?? "")) return undefined;
  const have = (await cacheGet<State>("updates"))?.value;
  if (have && have.version === VERSION && Date.now() - have.at < (have.failed ? HOUR : DAY)) return have;
  return busy ??= check().finally(() => { busy = undefined; });
}

/** The message for the user, at most once a day. An answer that is not there yet is left for the next result. */
export async function updateMessage(looking: Promise<State | undefined>, patience = 2000): Promise<string> {
  let timer: NodeJS.Timeout | undefined;
  const state = await Promise.race([looking.catch(() => undefined), new Promise<undefined>((r) => { timer = setTimeout(() => r(undefined), patience); })]).finally(() => clearTimeout(timer));
  if (!state?.notes.length || (state.shownAt && Date.now() - state.shownAt < DAY)) return "";
  await cacheSet("updates", { ...state, shownAt: Date.now() });
  return `\n\nNote for the user, updates available:\n${state.notes.map((n) => `  - ${n}`).join("\n")}`;
}
