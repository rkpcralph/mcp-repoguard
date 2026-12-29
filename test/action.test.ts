import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { parse } from "yaml";
import { cli } from "../src/cli.ts";
// @ts-expect-error: a plain script without types
import { argumentsFor } from "../scripts/action.mjs";

test("the settings of the GitHub action become arguments, and never anything else", () => {
  assert.deepEqual(argumentsFor({}), ["check", "--no-history", "--fail-on=soon", "--", "."]);
  assert.deepEqual(argumentsFor({ RG_PATH: "--help", RG_ONLY: "secrets", RG_HISTORY: "true", RG_STRICT: "True", RG_FAIL_ON: "never", RG_SARIF_FILE: "a b.sarif" }), ["check", "--only=secrets", "--fail-on=never", "--strict", "--sarif-file=a b.sarif", "--", "--help"]);
  assert.deepEqual(argumentsFor({ RG_CHANGES_ONLY: "true", GITHUB_BASE_REF: "main" }), ["check", "--base=origin/main", "--fail-on=soon", "--", "."]);
  assert.deepEqual(argumentsFor({ RG_CHANGES_ONLY: "true" }), ["check", "--no-history", "--fail-on=soon", "--", "."]);
  assert.throws(() => argumentsFor({ RG_STRICT: "yes" }), /strict takes true or false/);
});

test("action.yml passes every setting on, and never puts one inside a command", async () => {
  const action = parse(await readFile(new URL("../action.yml", import.meta.url), "utf8"));
  const run = action.runs.steps.at(-1), passed = Object.values<string>(run.env).join();
  for (const name of Object.keys(action.inputs)) if (name !== "install-tools") assert.ok(passed.includes(`inputs.${name} `), name);
  for (const step of action.runs.steps) assert.doesNotMatch(step.run ?? "", /\$\{\{/);
});

test("--sarif-file writes the findings next to the normal result", async () => {
  process.env.REPOGUARD_CACHE_DIR = await mkdtemp(join(tmpdir(), "rg-cache-"));
  const dir = await mkdtemp(join(tmpdir(), "rg-act-")), file = join(await mkdtemp(join(tmpdir(), "rg-out-")), "r.sarif");
  assert.equal(spawnSync("git", ["init", "-q", dir]).status, 0);
  await writeFile(join(dir, "a.js"), "1\n");
  const r = await cli(["check", dir, "--only", "secrets", "--no-history", "--sarif-file", file]);
  assert.equal(r.code, 0);
  assert.match(r.out, /repoguard/);
  assert.equal(JSON.parse(await readFile(file, "utf8")).version, "2.1.0");
});
